//! Control Plane mode — config broker with no proxy.
//!
//! The CP polls the database using the same incremental strategy as database
//! mode, but instead of proxying traffic, it broadcasts config deltas to
//! connected Data Planes and mesh nodes via dedicated tokio `broadcast`
//! channels → gRPC streams. On incremental poll failure, it falls back to a
//! full reload and broadcasts fresh snapshots to all subscribers.
//!
//! The admin API is read/write (same as database mode). The CP validates
//! DP client JWT tokens using `FERRUM_CP_DP_GRPC_JWT_SECRET` and requires
//! ConfigSync DPs to run the same build (exact build identity); mesh data
//! planes on MeshSubscribe are held to a `major.minor` version floor.

use arc_swap::ArcSwap;
use futures_util::StreamExt;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tracing::{debug, error, info, warn};

use crate::admin::jwt_auth::create_jwt_manager_from_env;
use crate::admin::{self, AdminState, AdminWriteApply};
use crate::config::EnvConfig;
use crate::config::config_change_watch::{AdminWritePollPacer, ConfigChangeWakeSignal};
use crate::config::db_backend::{self, DatabaseBackend, FullConfigLoadPurpose, IncrementalResult};
use crate::config::db_loader::{DatabaseStore, DbPoolConfig};
use crate::config::gateway_trust::{TrustPublicationScope, detect_gateway_trust_drift};
use crate::config::incremental_apply::{
    apply_incremental_partitions_to_config_snapshot,
    apply_incremental_to_config_snapshot as apply_incremental_to_config,
};
use crate::config::types::GatewayConfig;
use crate::config::validation_pipeline::{
    ConfigValidationRejection, collect_rejecting_runtime_config_errors,
    collect_rejecting_runtime_config_errors_with_cluster_domain, effective_k8s_cluster_domain,
};
use crate::dns::{DnsCache, DnsConfig};
use crate::grpc::cp_server::{CpGrpcServer, CpScope};
use crate::grpc::cp_trust::{
    CpDpTrustBundle, CpDpVerifier, CpDpVerifierStore, CpGrpcConnectInfo, PeerNamespaceScope,
};
use crate::grpc::mesh_registry::{
    MESH_NODE_REGISTRY_REAPER_INTERVAL, mesh_node_registry_stale_ttl,
};
use crate::grpc::mesh_server::MeshGrpcServer;
use crate::k8s_controller::{
    CpPublicationGate, K8sOverlaySlot, compose_db_with_k8s_overlay, empty_k8s_overlay_slot,
};
use crate::modes::FullReloadReason;
use crate::modes::file::ListenerJoinHandle;
use crate::modes::mesh::revision::MeshConfigRevision;
use crate::modes::startup_security;
use crate::startup::{sanitize_startup_cause, sanitize_startup_scalar, wait_for_start_signals};
use crate::util::conn_limit::{ConnLimiter, ConnPermit};
use crate::xds::XdsAdsServer;

/// Bounded grace period for the Kubernetes CRD controller's owned tasks
/// (watchers, reconciler, CRD reprobe) to observe shutdown and return.
///
/// Matches the background-handle drain budget below: a stuck controller task
/// is aborted and warned about rather than being allowed to wedge a rolling
/// restart.
const K8S_CONTROLLER_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Narrow full-load source used by the CP snapshot/cursor orchestration.
///
/// Keeping this smaller than [`DatabaseBackend`] makes the ordering contract
/// directly testable with a deterministic scripted source. Production stores
/// receive the blanket implementation below.
#[doc(hidden)]
#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait::async_trait]
pub trait CpFullLoadSource: Send + Sync {
    async fn load_full_config_for_purpose(
        &self,
        namespace: &str,
        purpose: FullConfigLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error>;

    async fn latest_change_sequence(&self, namespace: &str) -> Result<u64, anyhow::Error>;

    async fn latest_global_change_sequence(&self) -> Result<u64, anyhow::Error>;

    /// See [`DatabaseBackend::forget_consumer_quarantine_state`]: a loaded
    /// snapshot the CP rejects never goes live (issue #6060).
    fn forget_consumer_quarantine_state(&self, _namespace: &str) {}
}

#[async_trait::async_trait]
impl<T> CpFullLoadSource for T
where
    T: DatabaseBackend + ?Sized,
{
    async fn load_full_config_for_purpose(
        &self,
        namespace: &str,
        purpose: FullConfigLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error> {
        DatabaseBackend::load_full_config_for_purpose(self, namespace, purpose).await
    }

    async fn latest_change_sequence(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        DatabaseBackend::latest_change_sequence(self, namespace).await
    }

    async fn latest_global_change_sequence(&self) -> Result<u64, anyhow::Error> {
        DatabaseBackend::latest_global_change_sequence(self).await
    }

    fn forget_consumer_quarantine_state(&self, namespace: &str) {
        DatabaseBackend::forget_consumer_quarantine_state(self, namespace);
    }
}

/// Narrow incremental-load source used by the CP multi-namespace poll, so its
/// per-namespace concurrency and merge order are testable with a scripted
/// source. Production stores receive the blanket implementation below.
#[doc(hidden)]
#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait::async_trait]
pub trait CpIncrementalLoadSource: Send + Sync {
    async fn load_incremental_config(
        &self,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<IncrementalResult, anyhow::Error>;
}

#[async_trait::async_trait]
impl<T> CpIncrementalLoadSource for T
where
    T: DatabaseBackend + ?Sized,
{
    async fn load_incremental_config(
        &self,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<IncrementalResult, anyhow::Error> {
        DatabaseBackend::load_incremental_config(self, namespace, after_sequence).await
    }
}

/// Most per-namespace database loads one phase of a multi-namespace CP poll
/// (incremental deltas, pre-load change-sequence boundaries, full reloads)
/// runs at once. See [`cp_namespace_load_concurrency`] for the per-backend
/// budget actually used.
const CP_NAMESPACE_LOAD_CONCURRENCY_MAX: usize = 4;

/// Per-phase namespace-load budget for a multi-namespace CP poll.
///
/// - SQL: each in-flight full load holds one primary pool connection for its
///   whole snapshot transaction, and every buffered sibling starts its
///   `FERRUM_DB_POOL_ACQUIRE_TIMEOUT_SECONDS` deadline as soon as it is
///   polled. On a small pool, a namespace that would have loaded serially
///   could time out waiting for a sibling's transaction. The budget is a
///   quarter of `FERRUM_DB_POOL_MAX_CONNECTIONS` (leaving the rest for admin
///   traffic), capped at [`CP_NAMESPACE_LOAD_CONCURRENCY_MAX`]. Pools below 8
///   connections load serially, as before; the default pool of 32 gets 4.
/// - MongoDB ignores `FERRUM_DB_POOL_*` (pool size is the URI `maxPoolSize`,
///   driver default 10), and the driver's checkout waits without a deadline,
///   so over-subscription only queues. It uses the fixed maximum.
#[doc(hidden)]
pub fn cp_namespace_load_concurrency(db_type: &str, pool_max_connections: u32) -> usize {
    if db_type == "mongodb" {
        return CP_NAMESPACE_LOAD_CONCURRENCY_MAX;
    }
    let quarter_of_pool = (pool_max_connections / 4) as usize;
    quarter_of_pool.clamp(1, CP_NAMESPACE_LOAD_CONCURRENCY_MAX)
}

/// Stream of admitted CP gRPC connections handed to tonic's
/// `serve_with_incoming_shutdown`.
pub type CpGrpcIncomingStream =
    Pin<Box<dyn Stream<Item = Result<CpGrpcIo, std::io::Error>> + Send + 'static>>;

async fn reconcile_plugin_migrations_after_cp_reconnect(
    db: &Arc<dyn DatabaseBackend>,
    db_available: &AtomicBool,
    auto_apply: bool,
    needs_reconcile: &mut bool,
    context: &str,
) -> bool {
    if !*needs_reconcile {
        return true;
    }
    match crate::modes::handle_startup_plugin_migrations(db, auto_apply, "cp-recovery").await {
        Ok(()) => {
            *needs_reconcile = false;
            true
        }
        Err(_error) => {
            db_available.store(false, Ordering::Relaxed);
            warn!(
                "Control-plane custom-plugin migration reconciliation failed after {}. \
                 Admin writes and recovered configuration publication remain blocked.",
                context
            );
            false
        }
    }
}

/// One admitted CP gRPC connection.
///
/// Each variant owns a [`ConnPermit`] from the shared CP gRPC
/// [`ConnLimiter`]. The permit is acquired in the accept loop *before* any
/// per-socket handshake work is allocated and is dropped with this value —
/// i.e. when tonic finishes with the connection — so one permit bounds the
/// pre-authentication handshake **and** the completed (possibly idle) HTTP/2
/// session. See [`run_cp_grpc_tls_accept_loop`].
///
/// Public so external regression tests can drive the listener; all fields
/// remain private.
pub enum CpGrpcIo {
    /// Plaintext connection (loopback or explicit `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT`).
    Plain(Box<CpGrpcPlainIo>),
    /// TLS/mTLS connection with a completed handshake.
    Tls(Box<CpGrpcTlsIo>),
}

/// Plaintext CP gRPC connection plus its admission permit.
pub struct CpGrpcPlainIo {
    inner: TcpStream,
    /// Released when this value drops; see [`CpGrpcIo`].
    _permit: ConnPermit,
}

/// TLS/mTLS CP gRPC connection plus its admission permit.
pub struct CpGrpcTlsIo {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
    /// Namespace scope derived from the peer's SPIFFE certificate identity,
    /// computed once when the handshake completes rather than per request.
    ///
    /// `None` means the peer presented no certificate, or presented one that
    /// encodes no SPIFFE namespace. Either way it contributes no namespace
    /// evidence — a shared-CA certificate is not namespace authorization, and
    /// this value can only ever narrow what a verification credential already
    /// permits (advisory GHSA-3f2j-wwqw-grmg).
    peer_namespace_scope: Option<PeerNamespaceScope>,
    /// Released when this value drops; see [`CpGrpcIo`].
    _permit: ConnPermit,
}

impl AsyncRead for CpGrpcIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(&mut stream.inner).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(&mut stream.inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for CpGrpcIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(&mut stream.inner).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(&mut stream.inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(&mut stream.inner).poll_flush(cx),
            Self::Tls(stream) => Pin::new(&mut stream.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(&mut stream.inner).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(&mut stream.inner).poll_shutdown(cx),
        }
    }
}

impl Connected for CpGrpcIo {
    /// Ferrum's own connect info rather than tonic's `TcpConnectInfo`: the CP
    /// authorization path needs the mTLS peer's SPIFFE-derived namespace scope,
    /// and tonic's type carries only addresses.
    type ConnectInfo = CpGrpcConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        match self {
            Self::Plain(stream) => CpGrpcConnectInfo {
                local_addr: stream.inner.local_addr().ok(),
                remote_addr: stream.inner.peer_addr().ok(),
                // A plaintext connection has no peer certificate, so it
                // supplies no server-derived namespace evidence.
                peer_namespace_scope: None,
            },
            Self::Tls(stream) => CpGrpcConnectInfo {
                local_addr: stream.local_addr,
                remote_addr: stream.remote_addr,
                peer_namespace_scope: stream.peer_namespace_scope.clone(),
            },
        }
    }
}

/// Plaintext CP gRPC incoming stream, gated by the same shared
/// [`ConnLimiter`] as the TLS listener.
///
/// A plaintext socket allocates no handshake task, but tonic still holds one
/// connection (file descriptor + HTTP/2 state) per accepted socket for its
/// whole lifetime, so the same bound applies. Admission is non-blocking: a
/// refused socket is dropped and the stream continues, never stalling the
/// accept path.
pub fn cp_grpc_plain_incoming(
    listener: tokio::net::TcpListener,
    conn_limiter: Arc<ConnLimiter>,
) -> CpGrpcIncomingStream {
    let reject_log = Arc::new(std::sync::Mutex::new(
        crate::util::accept_backoff::LogRateLimiter::new(),
    ));
    let admitted = TcpListenerStream::new(listener).filter_map(move |accepted| {
        let conn_limiter = Arc::clone(&conn_limiter);
        let reject_log = Arc::clone(&reject_log);
        async move {
            let stream = match accepted {
                Ok(stream) => stream,
                // Surface accept errors to tonic unchanged.
                Err(error) => return Some(Err(error)),
            };
            // A socket whose peer address cannot be read cannot be accounted
            // per-IP; it is already broken, so fail closed.
            let Ok(remote_addr) = stream.peer_addr() else {
                debug!("Dropping CP gRPC connection: peer address unavailable");
                return None;
            };
            match conn_limiter.try_acquire(remote_addr.ip()) {
                Ok(permit) => Some(Ok(CpGrpcIo::Plain(Box::new(CpGrpcPlainIo {
                    inner: stream,
                    _permit: permit,
                })))),
                Err(reason) => {
                    log_cp_grpc_admission_rejection(&reject_log, remote_addr, reason);
                    // Dropping the socket closes it immediately.
                    None
                }
            }
        }
    });
    Box::pin(admitted)
}

/// TLS/mTLS CP gRPC incoming stream.
///
/// The accept loop runs in its own task and forwards completed handshakes over
/// a bounded channel; `conn_limiter` bounds how many sockets may be in that
/// pipeline at once. The limiter is created once per process and shared across
/// every certificate-reload generation (the cert rotates inside `tls_slot`, the
/// listener and limiter do not), so a reload cannot reset or duplicate the cap.
pub fn cp_grpc_tls_incoming(
    listener: tokio::net::TcpListener,
    tls_slot: crate::tls::SharedFrontendTls,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    handshake_timeout_seconds: u64,
    conn_limiter: Arc<ConnLimiter>,
) -> CpGrpcIncomingStream {
    let (tx, rx) = tokio::sync::mpsc::channel(1024);
    tokio::spawn(run_cp_grpc_tls_accept_loop(
        listener,
        tls_slot,
        shutdown_rx,
        handshake_timeout_seconds,
        tx,
        conn_limiter,
    ));
    Box::pin(ReceiverStream::new(rx))
}

/// Log one admission rejection, rate-limited to the first event plus a
/// per-second summary so a flood cannot itself become the DoS.
///
/// Only the source IP and a fixed rejection label are recorded — never
/// certificate material, JWTs, or any peer-supplied bytes (the peer is
/// unauthenticated and has sent nothing at this point).
fn log_cp_grpc_admission_rejection(
    reject_log: &std::sync::Mutex<crate::util::accept_backoff::LogRateLimiter>,
    remote_addr: SocketAddr,
    reason: crate::util::conn_limit::ConnRejectReason,
) {
    let suppressed = {
        let mut guard = match reject_log.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.on_event(crate::socket_opts::monotonic_now_ms())
    };
    if let Some(suppressed) = suppressed {
        warn!(
            suppressed,
            remote_addr = %remote_addr.ip(),
            reason = reason.as_label(),
            "CP gRPC connection rejected: connection limit reached"
        );
    }
}

/// CP gRPC TLS accept loop with bounded pre-authentication admission
/// (advisory GHSA-2xqr-7j7p-77qp).
///
/// A permit is acquired from `conn_limiter` **before** the per-socket
/// handshake task is spawned. An unauthenticated client that opens sockets and
/// withholds the TLS ClientHello therefore cannot allocate tasks, TLS state
/// machines, or cloned server configurations beyond the configured bound: the
/// excess socket is dropped (closed) in the accept loop itself. Acquisition is
/// `try_acquire`, so a saturated limiter never blocks the accept loop — it
/// fails closed and keeps accepting so legitimate peers are served as soon as
/// permits free.
///
/// The permit moves into the spawned task and, on a successful handshake, into
/// the [`CpGrpcTlsIo`] handed to tonic — so one permit covers the handshake and
/// the served HTTP/2 session, and is released exactly once (RAII) on every exit
/// path: handshake error, handshake timeout, empty TLS slot, channel-send
/// failure, listener shutdown, or connection close.
///
/// `handshake_timeout_seconds`
/// (`FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS`) is retained as defense in
/// depth: it retires slow handshakes so permits recycle, but it is not the
/// concurrency bound.
async fn run_cp_grpc_tls_accept_loop(
    listener: tokio::net::TcpListener,
    tls_slot: crate::tls::SharedFrontendTls,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    handshake_timeout_seconds: u64,
    tx: tokio::sync::mpsc::Sender<Result<CpGrpcIo, std::io::Error>>,
    conn_limiter: Arc<ConnLimiter>,
) {
    let mut accept_backoff = crate::util::accept_backoff::AcceptBackoff::new();
    let mut accept_err_log = crate::util::accept_backoff::LogRateLimiter::new();
    let reject_log = std::sync::Mutex::new(crate::util::accept_backoff::LogRateLimiter::new());
    loop {
        if *shutdown_rx.borrow() {
            return;
        }

        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, remote_addr)) => {
                        accept_backoff.on_success();
                        // Pre-authentication admission: bound the number of
                        // live handshakes before allocating any per-socket
                        // work. Over-limit sockets are closed here.
                        let permit = match conn_limiter.try_acquire(remote_addr.ip()) {
                            Ok(permit) => permit,
                            Err(reason) => {
                                log_cp_grpc_admission_rejection(&reject_log, remote_addr, reason);
                                drop(stream);
                                continue;
                            }
                        };
                        let tls_config = tls_slot.load().as_ref().clone();
                        let tx = tx.clone();
                        // `permit` is captured by this task and held for the
                        // handshake; on success it moves into the IO object so
                        // it also covers the served HTTP/2 session. Every other
                        // exit path drops it here, releasing the slot.
                        tokio::spawn(async move {
                            let Some(tls_config) = tls_config else {
                                debug!(
                                    remote_addr = %remote_addr.ip(),
                                    "Dropping CP gRPC TLS connection: TLS slot is empty"
                                );
                                drop(stream);
                                return;
                            };
                            let local_addr = stream.local_addr().ok();
                            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);
                            match crate::tls::accept_with_optional_timeout(
                                &acceptor,
                                stream,
                                handshake_timeout_seconds,
                                &remote_addr,
                                false,
                            )
                            .await
                            {
                                Ok(inner) => {
                                    // Derive the peer's namespace scope once,
                                    // here, from the verified leaf certificate.
                                    // rustls has already validated the chain
                                    // against the configured client CA; what
                                    // this adds is the *namespace* the peer's
                                    // SPIFFE identity encodes, which chain
                                    // validation alone cannot express.
                                    let peer_namespace_scope = inner
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .and_then(|certs| certs.first())
                                        .and_then(|leaf| {
                                            PeerNamespaceScope::from_peer_cert_der(leaf)
                                        });
                                    let io = CpGrpcIo::Tls(Box::new(CpGrpcTlsIo {
                                        inner,
                                        local_addr,
                                        remote_addr: Some(remote_addr),
                                        peer_namespace_scope,
                                        _permit: permit,
                                    }));
                                    let _ = tx.send(Ok(io)).await;
                                }
                                Err(error) => {
                                    debug!(
                                        remote_addr = %remote_addr.ip(),
                                        error = %error,
                                        "CP gRPC TLS handshake failed"
                                    );
                                }
                            }
                        });
                    }
                    Err(error) => {
                        // Bound the log rate independently of the backoff: an
                        // abort/reset flood is not backed off, so emit the
                        // first error then one summary per second with the
                        // suppressed count.
                        if let Some(suppressed) =
                            accept_err_log.on_event(crate::socket_opts::monotonic_now_ms())
                        {
                            error!(error = %error, suppressed, "Failed to accept CP gRPC connection");
                        }
                        // Back off on a sustained fd-exhaustion run so accept()
                        // cannot busy-spin a core.
                        if let Some(delay) = accept_backoff.on_error(error.kind()) {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
        }
    }
}

// Keep these events in this module so CP tracing targets remain unchanged.
// The database-mode capture regression exercises both modes' emitters.
pub(super) fn log_database_dns_change(hostname: &str, previous: &[IpAddr], current: &[IpAddr]) {
    info!(
        "Database DNS changed for {}: {} -> {}, reconnecting pool",
        sanitize_startup_scalar(hostname),
        sanitize_startup_scalar(format!("{previous:?}")),
        sanitize_startup_scalar(format!("{current:?}"))
    );
}

pub(super) fn log_database_dns_reconnect_failure(hostname: &str, _error: &anyhow::Error) {
    error!(
        "Failed to reconnect database pool after DNS change for {}: database reconnect failed",
        sanitize_startup_scalar(hostname)
    );
}

// CpScope::describe includes bare namespace values for Set; retain the scope
// labels and observed count without treating that description as a safe cause.
fn cp_scope_for_log(scope: &CpScope) -> String {
    match scope {
        CpScope::Single(namespace) => {
            format!("single namespace {}", sanitize_startup_scalar(namespace))
        }
        CpScope::Set(namespaces) => format!(
            "{} namespaces: [{}]",
            namespaces.len(),
            sanitize_startup_scalar(format!("{namespaces:?}"))
        ),
        CpScope::All => "ALL namespaces (cluster-wide)".to_string(),
    }
}

/// Resolve which namespaces the CP polling loop should load on each tick.
///
/// `Single(ns)` / `Set({ns, ...})` return the explicit list directly; `All`
/// dynamically discovers namespaces from authoritative primary reads so the CP
/// picks up new tenants without a restart. Returns at least one namespace
/// — when `All` is configured but the database is empty, we still load the
/// gateway's `FERRUM_NAMESPACE` so the admin API works on a fresh cluster.
///
/// `retain_from` is the published snapshot whose namespaces `All` keeps polling
/// even when discovery shrinks. Reading them visits every resource, so an
/// explicit scope, which has no use for them, never does (issue #8272).
async fn resolve_polled_namespaces(
    db: &dyn DatabaseBackend,
    scope: &CpScope,
    fallback: &str,
    retain_from: Option<&GatewayConfig>,
    previous_on_error: Option<&[String]>,
) -> Vec<String> {
    if let Some(explicit) = scope.explicit_namespaces() {
        return explicit;
    }
    let retained = || {
        retain_from
            .map(retained_polled_namespaces)
            .unwrap_or_default()
    };
    // CpScope::All — discover dynamically.
    match db.list_namespaces_authoritative().await {
        Ok(ns) => merge_discovered_namespaces(ns, &retained(), fallback),
        Err(_error) => {
            let ns = previous_on_error.map_or_else(retained, normalize_namespace_list);
            if !ns.is_empty() {
                warn!(
                    "CP scope=All: authoritative namespace discovery failed; keeping previous {} namespace(s): [{}]",
                    ns.len(),
                    sanitize_startup_scalar(ns.join(", "))
                );
                ns
            } else {
                warn!(
                    "CP scope=All: authoritative namespace discovery failed; falling back to \
                     FERRUM_NAMESPACE={}",
                    sanitize_startup_scalar(fallback)
                );
                vec![fallback.to_string()]
            }
        }
    }
}

fn merge_discovered_namespaces(
    discovered: Vec<String>,
    retain: &[String],
    fallback: &str,
) -> Vec<String> {
    let mut ns = normalize_namespace_list(&discovered);
    ns.extend(normalize_namespace_list(retain));
    ns.sort();
    ns.dedup();
    if ns.is_empty() {
        vec![fallback.to_string()]
    } else {
        ns
    }
}

fn normalize_namespace_list(namespaces: &[String]) -> Vec<String> {
    let mut ns: Vec<String> = namespaces
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    ns.sort();
    ns.dedup();
    ns
}

/// Every namespace `config` names, trimmed, sorted and deduplicated.
fn namespaces_referenced_by_config(config: &GatewayConfig) -> Vec<String> {
    // Deduplicate borrowed names: a snapshot holds many resources in few
    // namespaces, and only the distinct names are worth allocating.
    let namespaces: BTreeSet<&str> = config
        .known_namespaces
        .iter()
        .map(String::as_str)
        .chain(config.proxies.iter().map(|p| p.namespace.as_str()))
        .chain(config.consumers.iter().map(|c| c.namespace.as_str()))
        .chain(config.plugin_configs.iter().map(|pc| pc.namespace.as_str()))
        .chain(config.upstreams.iter().map(|u| u.namespace.as_str()))
        .chain(
            config
                .gateway_trust_bundles
                .iter()
                .map(|record| record.namespace.as_str()),
        )
        .map(str::trim)
        .filter(|namespace| !namespace.is_empty())
        .collect();
    namespaces.into_iter().map(ToOwned::to_owned).collect()
}

fn retained_polled_namespaces(config: &GatewayConfig) -> Vec<String> {
    #[cfg(test)]
    tests::RETAINED_NAMESPACE_SCANS.set(tests::RETAINED_NAMESPACE_SCANS.get() + 1);
    namespaces_referenced_by_config(config)
}

/// Multi-namespace incremental poll. Calls `load_incremental_config` once
/// per namespace, up to `concurrency` at a time (see
/// [`cp_namespace_load_concurrency`]). Load
/// failures for one namespace are isolated: other namespaces continue and the
/// failing namespace keeps its prior cursor (#2983).
///
/// Returns `Err` only when every namespace fails with a non-validation error
/// (connectivity / full-reload-required), so the poll loop can escalate to a
/// full fallback. A mix of successes and failures returns `Ok` with
/// `load_failures` populated.
async fn load_incremental_config_multi<B: CpIncrementalLoadSource + ?Sized>(
    db: &B,
    namespaces: &[String],
    after_sequences: &HashMap<String, u64>,
    concurrency: usize,
) -> Result<IncrementalMultiLoad, anyhow::Error> {
    if namespaces.len() <= 1 {
        let ns = namespaces.first().map(|s| s.as_str()).unwrap_or("ferrum");
        let after_sequence = after_sequences.get(ns).copied().unwrap_or(0);
        let result = db.load_incremental_config(ns, after_sequence).await?;
        let mut next_sequences = HashMap::new();
        next_sequences.insert(ns.to_string(), result.sequence_cursor);
        return Ok(IncrementalMultiLoad {
            result,
            next_sequences,
            load_failures: Vec::new(),
        });
    }

    let mut next_sequences = HashMap::new();
    let mut load_failures = Vec::new();
    let mut combined = IncrementalResult {
        added_or_modified_proxies: Vec::new(),
        removed_proxy_ids: Vec::new(),
        added_or_modified_consumers: Vec::new(),
        removed_consumer_ids: Vec::new(),
        added_or_modified_plugin_configs: Vec::new(),
        removed_plugin_config_ids: Vec::new(),
        added_or_modified_upstreams: Vec::new(),
        removed_upstream_ids: Vec::new(),
        sequence_cursor: namespaces
            .iter()
            .filter_map(|ns| after_sequences.get(ns).copied())
            .max()
            .unwrap_or(0),
        poll_timestamp: crate::time_compat::UtcTimestamp::now(),
    };
    let mut any_success = false;
    let mut last_hard_error: Option<anyhow::Error> = None;
    // Each namespace's delta is a separate namespace-predicated, read-only
    // query sequence with no transaction and no input from another namespace's
    // result, so the loads can overlap. A window of at most `concurrency` loads
    // is in flight; `FuturesOrdered` yields outcomes in admission order, which
    // is namespace order, so the merge below sees exactly the sequence the
    // serial loop did. A new load is admitted only after the oldest outcome is
    // merged, so once an escalation is seen nothing further is admitted; at
    // most `concurrency - 1` later loads that had already started are drained.
    let concurrency = concurrency.max(1);
    let mut unadmitted = namespaces.iter();
    let mut in_flight = futures_util::stream::FuturesOrdered::new();
    for ns in unadmitted.by_ref().take(concurrency) {
        in_flight.push_back(
            db.load_incremental_config(ns, after_sequences.get(ns).copied().unwrap_or(0)),
        );
    }
    let mut outcome_namespaces = namespaces.iter();
    while let Some(outcome) = in_flight.next().await {
        // Outcomes arrive in admission order, so this never runs dry first.
        let Some(ns) = outcome_namespaces.next() else {
            break;
        };
        match outcome {
            Ok(mut delta) => {
                any_success = true;
                next_sequences.insert(ns.clone(), delta.sequence_cursor);
                combined
                    .added_or_modified_proxies
                    .append(&mut delta.added_or_modified_proxies);
                combined
                    .removed_proxy_ids
                    .append(&mut delta.removed_proxy_ids);
                combined
                    .added_or_modified_consumers
                    .append(&mut delta.added_or_modified_consumers);
                combined
                    .removed_consumer_ids
                    .append(&mut delta.removed_consumer_ids);
                combined
                    .added_or_modified_plugin_configs
                    .append(&mut delta.added_or_modified_plugin_configs);
                combined
                    .removed_plugin_config_ids
                    .append(&mut delta.removed_plugin_config_ids);
                combined
                    .added_or_modified_upstreams
                    .append(&mut delta.added_or_modified_upstreams);
                combined
                    .removed_upstream_ids
                    .append(&mut delta.removed_upstream_ids);
                combined.sequence_cursor = combined.sequence_cursor.max(delta.sequence_cursor);
                combined.poll_timestamp = combined.poll_timestamp.min(delta.poll_timestamp);
            }
            Err(error) => {
                // Consumer changes escalate to full reload for the whole CP —
                // credential rehydration is not safe to partition. A
                // standalone MongoDB refuses incremental loads for every
                // namespace by design, so it takes the same full-reload
                // path instead of an ERROR per namespace (#7682). A refused
                // batched read would be refused again on every poll, and a
                // cursor the change log cannot serve stays unusable.
                if db_backend::is_incremental_full_reload_required(&error)
                    || db_backend::is_change_log_cursor_unusable(&error)
                    || db_backend::is_standalone_mongo_incremental_refusal(&error)
                    || db_backend::is_incremental_batch_read_rejected(&error)
                {
                    // Admit nothing more. Loads already started run to
                    // completion (never dropped mid-query) and are discarded.
                    while in_flight.next().await.is_some() {}
                    return Err(error);
                }
                error!(
                    namespace = %sanitize_startup_scalar(ns),
                    error = "database incremental load failed",
                    "CP incremental load failed for namespace; keeping last-known-good cursor and continuing other namespaces"
                );
                load_failures.push((ns.clone(), error.to_string()));
                last_hard_error = Some(error);
            }
        }
        if let Some(next_ns) = unadmitted.next() {
            in_flight.push_back(db.load_incremental_config(
                next_ns,
                after_sequences.get(next_ns).copied().unwrap_or(0),
            ));
        }
    }
    if !any_success {
        return Err(last_hard_error.unwrap_or_else(|| {
            anyhow::anyhow!("CP incremental multi-namespace load failed for every namespace")
        }));
    }
    Ok(IncrementalMultiLoad {
        result: combined,
        next_sequences,
        load_failures,
    })
}

/// Outcome of a multi-namespace incremental load with per-namespace isolation.
///
/// Deliberately not `Debug`: `IncrementalResult` carries consumer credentials
/// and intentionally omits a `Debug` impl so it can never be formatted into a
/// log line.
struct IncrementalMultiLoad {
    result: IncrementalResult,
    /// Cursors only for namespaces whose load succeeded.
    next_sequences: HashMap<String, u64>,
    /// `(namespace, error)` for namespaces whose delta load failed outright
    /// (connectivity / decode). These keep their prior cursor and their
    /// last-known-good resources; they are NOT validation rejections.
    load_failures: Vec<(String, String)>,
}

/// Load and merge per-namespace `GatewayConfig`s into a single combined config.
///
/// The CP holds one in-memory `GatewayConfig` even when serving multiple
/// namespaces (so admin / observability paths still see the whole picture).
/// Per-DP broadcasts filter to a single namespace at send time, and the
/// DP-side namespace filter in `dp_client::filter_config_to_namespace` is a
/// defense-in-depth backstop.
///
/// Validation/decode failures for one namespace are isolated (#2983): the
/// failing namespace retains its last-known-good resources from `previous`,
/// other namespaces continue to refresh, and `rejected_namespaces` names the
/// failures for observability.
async fn load_full_config_multi<B: CpFullLoadSource + ?Sized>(
    db: &B,
    namespaces: &[String],
    previous: &GatewayConfig,
    concurrency: usize,
) -> Result<FullLoadMultiOutcome, CpFullReloadError> {
    if namespaces.len() <= 1 {
        let ns = namespaces.first().map(|s| s.as_str()).unwrap_or("ferrum");
        let config = db
            .load_full_config_for_purpose(ns, FullConfigLoadPurpose::ControlPlane)
            .await?;
        let mut config = prepare_cp_full_snapshot(config).inspect_err(|_| {
            db.forget_consumer_quarantine_state(ns);
        })?;
        // `mesh` is owned by the K8s overlay slot, never by a DB snapshot; the
        // publication step re-merges it (#2982).
        config.mesh = None;
        return Ok(FullLoadMultiOutcome {
            config,
            rejected_namespaces: Vec::new(),
            refreshed_namespaces: vec![ns.to_string()],
            failed_namespaces: Vec::new(),
        });
    }

    let mut acc = MultiNsFullLoadAcc::new();
    let mut last_hard_error: Option<anyhow::Error> = None;

    // Each namespace's full load is its own namespace-scoped, read-only
    // snapshot transaction/session on its own pool connection, and the
    // consumer-quarantine state it records is keyed by namespace, so the loads
    // can overlap. Every load runs to completion (no fail-fast drop of an
    // in-flight transaction) and outcomes are applied in namespace order, so
    // resource order, the namespace lists and `last_hard_error` match the
    // serial loop. Validation below still runs on this task, one namespace at
    // a time.
    let loads: Vec<_> = namespaces
        .iter()
        .map(|ns| db.load_full_config_for_purpose(ns, FullConfigLoadPurpose::ControlPlane))
        .collect();
    let outcomes: Vec<Result<GatewayConfig, anyhow::Error>> = futures_util::stream::iter(loads)
        .buffered(concurrency.max(1))
        .collect()
        .await;

    for (ns, outcome) in namespaces.iter().zip(outcomes) {
        match outcome {
            Ok(raw) => match prepare_cp_full_snapshot(raw) {
                Ok(next) => {
                    acc.apply_success(ns, next);
                }
                Err(error) => {
                    db.forget_consumer_quarantine_state(ns);
                    error!(
                        namespace = %sanitize_startup_scalar(ns),
                        error = %sanitize_startup_cause(&error, &[]),
                        "CP full config rejected for namespace; retaining last-known-good resources"
                    );
                    acc.apply_rejected(previous, ns, error.to_string());
                }
            },
            Err(error) => {
                if crate::modes::is_poll_validation_rejection(&error) {
                    error!(
                        namespace = %sanitize_startup_scalar(ns),
                        error = %sanitize_startup_cause(&error, &[]),
                        "CP full config load rejected for namespace; retaining last-known-good resources"
                    );
                    acc.apply_rejected(previous, ns, error.to_string());
                } else {
                    error!(
                        namespace = %sanitize_startup_scalar(ns),
                        error = "database full config load failed",
                        "CP full config load failed for namespace; retaining last-known-good resources"
                    );
                    acc.apply_failed(previous, ns);
                    last_hard_error = Some(error);
                }
            }
        }
    }

    acc.finish(previous, last_hard_error)
}

/// Per-namespace outcome of a CP full reload that ended in a validation
/// rejection because no namespace refreshed, or because an All-scope reload
/// publishing a store-global revision refused as a whole (issue #8059).
///
/// The rejection is returned as an error, so the reload's per-namespace outcome
/// never reaches [`settle_full_reload_rejection_state`]. This rides out of band
/// on [`CpFullReloadError`] rather than wrapping the rejection in an `anyhow`
/// context, so the caller can mark the namespaces whose load FAILED
/// (connectivity, decode, unreadable change boundary) stale in
/// source-freshness tracking and clear the ones it did read while leaving the
/// underlying error's `Display` / `to_string()` (for example
/// `RowDecodeRejection`'s row id and decode reason, issue #2997), `{:#}` cause
/// chain, `sanitize_startup_cause`, and typed downcasts untouched.
#[derive(Debug, Default)]
struct CpFullReloadRejectionNamespaces {
    /// Namespaces whose load failed outright in this reload.
    failed: Vec<String>,
    /// Namespaces this reload read from the source (validation-rejected, or
    /// loaded cleanly in an All-scope reload that refused as a whole).
    read: Vec<String>,
}

impl CpFullReloadRejectionNamespaces {
    fn merge(&mut self, loaded: &[String], failed: &[String]) {
        for namespace in failed {
            if !self.failed.contains(namespace) {
                self.failed.push(namespace.clone());
            }
        }
        for namespace in loaded {
            if !self.failed.contains(namespace) && !self.read.contains(namespace) {
                self.read.push(namespace.clone());
            }
        }
        let failed = &self.failed;
        self.read.retain(|namespace| !failed.contains(namespace));
    }
}

/// Failure from a CP full reload, pairing the underlying unwrapped error with
/// the per-namespace outcome when the reload ended in a validation rejection
/// (issue #8059).
#[derive(Debug)]
#[doc(hidden)]
pub struct CpFullReloadError {
    /// Underlying reload error, unwrapped so `Display` / `to_string()`,
    /// `sanitize_startup_cause`, `{:#}`, and typed downcasts see the original
    /// rejection or connectivity error unchanged.
    pub error: anyhow::Error,
    rejection_namespaces: CpFullReloadRejectionNamespaces,
}

impl std::fmt::Display for CpFullReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl From<anyhow::Error> for CpFullReloadError {
    fn from(error: anyhow::Error) -> Self {
        Self {
            error,
            rejection_namespaces: CpFullReloadRejectionNamespaces::default(),
        }
    }
}

impl CpFullReloadError {
    /// Record the namespaces a validation-rejected CP full reload attempted
    /// (`loaded`) and the ones whose load failed (`failed`); a loaded namespace
    /// that did not fail was read. Merges with any outcome recorded deeper in
    /// the reload. A connectivity error is left with empty lists: it marks the
    /// whole config source unavailable, which already covers every namespace.
    fn annotate_rejection(mut self, loaded: &[String], failed: &[String]) -> Self {
        if crate::modes::is_poll_validation_rejection(&self.error) {
            self.rejection_namespaces.merge(loaded, failed);
        }
        self
    }
}

/// The namespaces a CP full reload failed to load when the reload as a whole
/// ended in a validation rejection (issue #8059). Empty when none failed.
#[doc(hidden)]
pub fn cp_full_reload_error_failed_namespaces(error: &CpFullReloadError) -> &[String] {
    error.rejection_namespaces.failed.as_slice()
}

/// The namespaces a CP full reload that ended in a validation rejection read
/// from the source (issue #8059).
#[doc(hidden)]
pub fn cp_full_reload_error_read_namespaces(error: &CpFullReloadError) -> &[String] {
    error.rejection_namespaces.read.as_slice()
}

/// Source-freshness half of settling a CP full reload that returned a
/// validation rejection (issues #7639, #8059): every namespace whose load
/// failed in that reload is marked stale, every namespace it read is cleared,
/// and a namespace the reload did not cover keeps its state. Unlike
/// [`settle_full_reload_rejection_state`] the rest of the map is not replaced:
/// the namespace list a rejected reload covered is not recorded as polled, so
/// it may omit a namespace that is still failing. Call it before
/// `record_config_validation_rejection` on every full-reload rejection arm.
#[doc(hidden)]
pub fn record_full_reload_rejection_namespace_failures(
    source_freshness: &crate::grpc::configsync_lifecycle::CpConfigSourceFreshness,
    error: &CpFullReloadError,
) {
    source_freshness.record_partial_namespace_load_outcome(
        cp_full_reload_error_failed_namespaces(error)
            .iter()
            .map(String::as_str),
        cp_full_reload_error_read_namespaces(error)
            .iter()
            .map(String::as_str),
    );
}

/// A loaded snapshot that will not publish must not leave its namespace marked
/// free of consumer quarantine (issue #6060).
fn forget_consumer_quarantine_states<B: CpFullLoadSource + ?Sized>(db: &B, namespaces: &[String]) {
    for namespace in namespaces {
        db.forget_consumer_quarantine_state(namespace);
    }
}

/// Pure accumulator for multi-namespace CP full loads. `load_full_config_multi`
/// feeds per-namespace outcomes here so stamp / LKG aggregation is unit-testable
/// without implementing `DatabaseBackend`.
///
/// Not `Debug`: the combined `GatewayConfig` carries consumer credentials.
struct MultiNsFullLoadAcc {
    combined: Option<GatewayConfig>,
    /// Earliest `loaded_at` among the namespaces that actually loaded. A
    /// published CP FULL_SNAPSHOT carries `ConfigUpdate.version =
    /// config.loaded_at`, which is the DP's monotonic ordering watermark and its
    /// cross-source staleness fence. When the first namespaces in the list fail,
    /// `combined` is seeded from `previous` — so without this the snapshot would
    /// be broadcast under the *already applied* stamp, leaving the DP watermark
    /// stuck behind content that did change. Taken from the loads (not
    /// `Utc::now()`) so the stamp still precedes every query, preserving the
    /// full-load safety margin. The minimum, not the first in namespace order,
    /// because namespace loads run concurrently and may stamp in any order.
    fresh_loaded_at: Option<crate::time_compat::UtcTimestamp>,
    rejected_namespaces: Vec<(String, String)>,
    refreshed_namespaces: Vec<String>,
    failed_namespaces: Vec<String>,
    any_success: bool,
}

impl MultiNsFullLoadAcc {
    fn new() -> Self {
        Self {
            combined: None,
            fresh_loaded_at: None,
            rejected_namespaces: Vec::new(),
            refreshed_namespaces: Vec::new(),
            failed_namespaces: Vec::new(),
            any_success: false,
        }
    }

    fn ensure_seeded(&mut self, previous: &GatewayConfig) -> &mut GatewayConfig {
        self.combined.get_or_insert_with(|| {
            // Seed metadata from the previous snapshot so trust_bundles /
            // version stay coherent while namespaced resources are rebuilt.
            let mut seed = previous.clone();
            clear_namespaced_resources(&mut seed);
            seed
        })
    }

    fn apply_success(&mut self, ns: &str, mut next: GatewayConfig) {
        self.any_success = true;
        self.refreshed_namespaces.push(ns.to_string());
        self.fresh_loaded_at = Some(
            self.fresh_loaded_at
                .map_or(next.loaded_at, |earliest| earliest.min(next.loaded_at)),
        );
        match &mut self.combined {
            None => self.combined = Some(next),
            Some(acc) => {
                acc.proxies.append(&mut next.proxies);
                acc.consumers.append(&mut next.consumers);
                acc.plugin_configs.append(&mut next.plugin_configs);
                acc.upstreams.append(&mut next.upstreams);
                acc.gateway_trust_bundles
                    .append(&mut next.gateway_trust_bundles);
            }
        }
    }

    fn apply_rejected(&mut self, previous: &GatewayConfig, ns: &str, message: String) {
        self.rejected_namespaces.push((ns.to_string(), message));
        append_namespace_resources_from(self.ensure_seeded(previous), previous, ns);
    }

    fn apply_failed(&mut self, previous: &GatewayConfig, ns: &str) {
        self.failed_namespaces.push(ns.to_string());
        append_namespace_resources_from(self.ensure_seeded(previous), previous, ns);
    }

    fn finish(
        self,
        previous: &GatewayConfig,
        last_hard_error: Option<anyhow::Error>,
    ) -> Result<FullLoadMultiOutcome, CpFullReloadError> {
        if !self.any_success {
            if !self.rejected_namespaces.is_empty() {
                // All namespaces failed validation — surface a typed rejection so
                // the poll loop raises config_rejected and keeps admin writable.
                let errors: Vec<String> = self
                    .rejected_namespaces
                    .iter()
                    .map(|(ns, msg)| format!("namespace {ns:?}: {msg}"))
                    .collect();
                // Namespaces whose load FAILED in this same reload still need
                // to reach source-freshness tracking, so carry them out of band
                // alongside the rejection instead of dropping them (issue #8059).
                return Err(CpFullReloadError::from(
                    ConfigValidationRejection {
                        backend: "CP",
                        errors,
                    }
                    .into_anyhow(),
                )
                .annotate_rejection(&[], &self.failed_namespaces));
            }
            return Err(last_hard_error
                .unwrap_or_else(|| {
                    anyhow::anyhow!("CP full multi-namespace load failed for every namespace")
                })
                .into());
        }

        let mut config = self.combined.unwrap_or_else(|| previous.clone());
        // Stamp the snapshot with the earliest successful load's timestamp even when
        // the accumulator was seeded from `previous`, so the broadcast
        // `ConfigUpdate.version` advances with the content it describes.
        if let Some(loaded_at) = self.fresh_loaded_at {
            config.loaded_at = loaded_at;
        }
        // Preserve non-namespaced mesh overlay ownership: mesh comes from the
        // K8s overlay re-merge at publication time, not from DB full loads.
        config.mesh = None;
        config.k8s_mesh_slice_source = None;
        // Canonical ordering so two CP replicas that loaded the same store
        // produce byte-identical snapshots (issue #3727).
        config.sort_gateway_trust_bundles();
        Ok(FullLoadMultiOutcome {
            config,
            rejected_namespaces: self.rejected_namespaces,
            refreshed_namespaces: self.refreshed_namespaces,
            failed_namespaces: self.failed_namespaces,
        })
    }
}

/// Not `Debug`: `GatewayConfig` carries consumer credentials, so this outcome
/// must never be formattable into a log line.
struct FullLoadMultiOutcome {
    config: GatewayConfig,
    /// `(namespace, error)` for namespaces whose snapshot was REJECTED by the
    /// runtime validation contract (backend reachable, data invalid).
    rejected_namespaces: Vec<(String, String)>,
    /// Namespaces whose snapshot loaded and validated; only these advance a
    /// change-sequence cursor and only these are broadcast.
    refreshed_namespaces: Vec<String>,
    /// Namespaces whose snapshot load failed outright (connectivity / decode)
    /// rather than being rejected by validation.
    failed_namespaces: Vec<String>,
}

fn clear_namespaced_resources(config: &mut GatewayConfig) {
    config.proxies.clear();
    config.consumers.clear();
    config.plugin_configs.clear();
    config.upstreams.clear();
    // Gateway trust bundles are namespace-keyed resources, so they are rebuilt
    // per namespace exactly like the four above (issue #3727). Leaving a stale
    // record here would let a namespace that failed to reload keep publishing
    // trust it no longer owns.
    config.gateway_trust_bundles.clear();
    // The unpartitioned slot is a per-subscriber PROJECTION, never combined-CP
    // state: a multi-namespace snapshot must not carry any namespace's trust in
    // it. `filter_config_to_namespace_for_scope` re-derives it per subscriber.
    config.trust_bundles = None;
}

fn remove_namespace_resources(config: &mut GatewayConfig, namespace: &str) {
    config.proxies.retain(|p| p.namespace != namespace);
    config.consumers.retain(|c| c.namespace != namespace);
    config.plugin_configs.retain(|pc| pc.namespace != namespace);
    config.upstreams.retain(|u| u.namespace != namespace);
    config
        .gateway_trust_bundles
        .retain(|record| record.namespace != namespace);
}

fn append_namespace_resources_from(
    target: &mut GatewayConfig,
    source: &GatewayConfig,
    namespace: &str,
) {
    target.proxies.extend(
        source
            .proxies
            .iter()
            .filter(|p| p.namespace == namespace)
            .cloned(),
    );
    target.consumers.extend(
        source
            .consumers
            .iter()
            .filter(|c| c.namespace == namespace)
            .cloned(),
    );
    target.plugin_configs.extend(
        source
            .plugin_configs
            .iter()
            .filter(|pc| pc.namespace == namespace)
            .cloned(),
    );
    target.upstreams.extend(
        source
            .upstreams
            .iter()
            .filter(|u| u.namespace == namespace)
            .cloned(),
    );
    target.gateway_trust_bundles.extend(
        source
            .gateway_trust_bundles
            .iter()
            .filter(|record| record.namespace == namespace)
            .cloned(),
    );
    if !target.known_namespaces.iter().any(|ns| ns == namespace) {
        target.known_namespaces.push(namespace.to_string());
    }
}

/// Replace one namespace's resources in `config` with the last-known-good copy
/// from `previous`. Used when a namespace cannot be safely refreshed or
/// published (e.g. its pre-load change boundary is unreadable), so its prior
/// resources and cursor must remain intact.
fn restore_namespace_last_known_good(
    config: &mut GatewayConfig,
    previous: &GatewayConfig,
    namespace: &str,
) {
    remove_namespace_resources(config, namespace);
    append_namespace_resources_from(config, previous, namespace);
}

/// The cursor each namespace's content in a full-load snapshot stands at: the
/// boundary just captured when the namespace was refreshed, and its last
/// accepted cursor when it kept its previous content.
///
/// Without the second part, a partial reload would sum fewer namespaces than the
/// snapshot holds. The published revision is the lower limit, so it would win
/// over that smaller sum and new content would go out at an unchanged revision,
/// which a mesh data plane refuses as divergent (issue #8510).
///
/// A namespace without an accepted cursor contributes nothing: this process
/// never published content for it.
fn full_load_snapshot_sequences<'a>(
    namespaces: &[String],
    previous: &HashMap<String, u64>,
    refreshed: &'a HashMap<String, u64>,
) -> Cow<'a, HashMap<String, u64>> {
    if namespaces.iter().all(|ns| refreshed.contains_key(ns)) {
        return Cow::Borrowed(refreshed);
    }
    let sequences = namespaces
        .iter()
        .filter_map(|namespace| {
            refreshed
                .get(namespace)
                .or_else(|| previous.get(namespace))
                .map(|sequence| (namespace.clone(), *sequence))
        })
        .collect();
    Cow::Owned(sequences)
}

/// Load every namespace in scope and stamp the combined snapshot with its mesh
/// revision.
///
/// `previous` is the snapshot a namespace falls back to when it cannot be
/// refreshed, and `previous_sequences` the cursors that snapshot was accepted
/// at. The returned cursors cover only the refreshed namespaces.
#[allow(clippy::too_many_arguments)]
async fn load_full_config_multi_with_sequence(
    db: &(impl CpFullLoadSource + ?Sized),
    namespaces: &[String],
    previous: &GatewayConfig,
    previous_sequences: &HashMap<String, u64>,
    scope: &CpScope,
    mesh_authority: Option<&str>,
    mesh_sequence_floor: u64,
    concurrency: usize,
) -> Result<(FullLoadMultiOutcome, HashMap<String, u64>), CpFullReloadError> {
    let boundary_namespaces = if namespaces.is_empty() {
        vec!["ferrum".to_string()]
    } else {
        namespaces.to_vec()
    };

    // Capture every durable boundary BEFORE starting any corresponding
    // resource load. SQL and replica-set Mongo loads end their snapshot
    // transaction before this helper regains control; reading a cursor after
    // that point could stamp an older snapshot with a concurrently committed
    // change and then permanently skip its delta. A conservative pre-load
    // boundary may cause a newer row already present in the snapshot to be
    // harmlessly replayed by the next incremental poll, but it cannot skip a
    // write the snapshot may not contain.
    //
    let publishes_store_global_revision = mesh_authority.is_some() && matches!(scope, CpScope::All);

    // A sequenced All-scope revision domain is store-global, so that watermark
    // must be captured before even the per-namespace boundaries and resource
    // loads.
    let store_global_sequence = if publishes_store_global_revision {
        db.latest_global_change_sequence().await?
    } else {
        0
    };

    // Boundary reads are independent per-namespace autocommit reads. The
    // required order is between phases (store-global watermark, then every
    // namespace boundary, then every resource load), not within one, so read
    // them with bounded concurrency and finish the whole phase before any
    // resource load starts. Results are applied in namespace order.
    let boundary_reads: Vec<_> = boundary_namespaces
        .iter()
        .map(|ns| db.latest_change_sequence(ns))
        .collect();
    let boundaries: Vec<Result<u64, anyhow::Error>> = futures_util::stream::iter(boundary_reads)
        .buffered(concurrency.max(1))
        .collect()
        .await;

    let mut sequences = HashMap::new();
    let mut boundary_failed_namespaces = Vec::new();
    for (ns, boundary) in boundary_namespaces.iter().zip(boundaries) {
        match boundary {
            Ok(sequence) => {
                sequences.insert(ns.clone(), sequence);
            }
            Err(_error) => {
                error!(
                    namespace = %sanitize_startup_scalar(ns),
                    error = "database change-sequence lookup failed",
                    "CP could not capture the change-sequence boundary for namespace before a \
                     full reload; retaining last-known-good resources, leaving its cursor \
                     unchanged, and skipping its resource load and broadcast"
                );
                boundary_failed_namespaces.push(ns.clone());
            }
        }
    }

    // A sequenced All-scope watermark covers every namespace in the store. If
    // even one namespace cannot establish its pre-load boundary, retaining that
    // namespace's older LKG content and stamping the combined config with the
    // global watermark would overstate the snapshot. Keep the entire prior
    // snapshot/cursor set instead. Explicit scopes and unsequenced All scope do
    // not publish a global revision, so they retain per-tenant continuation
    // below.
    if publishes_store_global_revision && !boundary_failed_namespaces.is_empty() {
        return Err(anyhow::anyhow!(
            "CP All-scope full reload could not capture every namespace boundary; retaining the \
             prior snapshot and cursors"
        )
        .into());
    }

    let load_namespaces: Vec<String> = boundary_namespaces
        .iter()
        .filter(|namespace| sequences.contains_key(*namespace))
        .cloned()
        .collect();
    let mut outcome = if load_namespaces.is_empty() {
        let mut config = previous.clone();
        config.mesh = None;
        config.k8s_mesh_slice_source = None;
        FullLoadMultiOutcome {
            config,
            rejected_namespaces: Vec::new(),
            refreshed_namespaces: Vec::new(),
            failed_namespaces: Vec::new(),
        }
    } else {
        load_full_config_multi(db, &load_namespaces, previous, concurrency)
            .await
            .inspect_err(|_| forget_consumer_quarantine_states(db, &load_namespaces))
            // A namespace whose pre-load boundary read failed was never loaded;
            // a rejection of the rest must still report it, and every loaded
            // namespace that did not fail was read (issue #8059).
            .map_err(|error| {
                error.annotate_rejection(&load_namespaces, &boundary_failed_namespaces)
            })?
    };

    // The same whole-store rule applies after resource loading when the
    // snapshot will publish a global revision. An unsequenced `All` snapshot
    // preserves the per-namespace LKG continuation contract.
    if publishes_store_global_revision {
        // Nothing below publishes, so no namespace loaded here may keep the
        // clean consumer-quarantine state its load recorded (issue #6060).
        if !outcome.failed_namespaces.is_empty() || !outcome.rejected_namespaces.is_empty() {
            forget_consumer_quarantine_states(db, &load_namespaces);
        }
        if !outcome.failed_namespaces.is_empty() {
            return Err(anyhow::anyhow!(
                "CP All-scope full reload could not refresh every namespace; retaining the prior \
                 snapshot and cursors"
            )
            .into());
        }
        if !outcome.rejected_namespaces.is_empty() {
            let errors = outcome
                .rejected_namespaces
                .iter()
                .map(|(namespace, message)| format!("namespace {namespace:?}: {message}"))
                .collect();
            // Every namespace loaded (none failed: that returned above), so the
            // refusal still proves each one was read (issue #8059).
            return Err(CpFullReloadError::from(
                ConfigValidationRejection {
                    backend: "CP",
                    errors,
                }
                .into_anyhow(),
            )
            .annotate_rejection(&load_namespaces, &[]));
        }
    }

    // A boundary-read failure demotes only that namespace. It was deliberately
    // excluded from the resource load, so restore its LKG partition when other
    // namespaces refreshed successfully and leave its prior polling cursor
    // untouched (#2983).
    for namespace in boundary_failed_namespaces {
        restore_namespace_last_known_good(&mut outcome.config, previous, &namespace);
        if !outcome.failed_namespaces.contains(&namespace) {
            outcome.failed_namespaces.push(namespace);
        }
    }

    // A resource load/validation failure also keeps its prior cursor. Retain
    // only boundaries whose corresponding snapshots actually refreshed.
    sequences.retain(|namespace, _| outcome.refreshed_namespaces.contains(namespace));

    // When every namespace failed outright (zero refreshed and zero
    // validation-rejected), the backing store is unreachable or unusable
    // rather than experiencing an isolated tenant failure. Returning Err lets
    // the poll loop mark the config source unavailable, attempt failover
    // reconnects, and avoid falsely flipping `db_available` back to true,
    // while keeping per-namespace LKG continuation whenever at least one
    // namespace refreshed or was validation-rejected.
    if outcome.refreshed_namespaces.is_empty()
        && outcome.rejected_namespaces.is_empty()
        && !outcome.failed_namespaces.is_empty()
    {
        // When `load_namespaces` was non-empty, `load_full_config_multi` either
        // refreshed/rejected at least one namespace or already returned `Err`
        // (forgetting quarantine states via `inspect_err` above).
        debug_assert!(
            load_namespaces.is_empty(),
            "all-failed Ok outcome is only reachable when every boundary lookup failed"
        );
        return Err(anyhow::anyhow!(
            "CP full reload failed for all {} namespace(s); retaining prior snapshot and cursors",
            outcome.failed_namespaces.len()
        )
        .into());
    }

    // Sequence domain is scope-dependent (issue #2473 / #4130):
    // - Explicit Single/Set: saturating sum of the same per-namespace durable
    //   cursors incremental polling advances from, so an unrelated namespace
    //   cannot make a restarted replica jump ahead of its identical running peer.
    // - All: store-wide sum of per-namespace high-water marks, so a namespace
    //   that disappears after its last resource is deleted cannot rewind a
    //   restarted CP, and a write in one namespace still advances the stamp
    //   when another namespace already holds a higher auto-increment id.
    // The in-process floor is applied only after those safe captures and acts
    // solely as a monotonic lower bound while the process is alive.
    let mesh_sequence = if mesh_authority.is_some() {
        let snapshot_sequences =
            full_load_snapshot_sequences(&boundary_namespaces, previous_sequences, &sequences);
        scope.mesh_full_load_sequence(
            &snapshot_sequences,
            store_global_sequence,
            mesh_sequence_floor,
        )
    } else {
        0
    };
    stamp_mesh_revision(&mut outcome.config, mesh_authority, mesh_sequence);
    Ok((outcome, sequences))
}

/// External-test view of CP full-load sequencing without exposing the
/// credential-bearing internal outcome type.
#[doc(hidden)]
pub struct CpFullLoadSequenceOutcomeForTest {
    pub config: GatewayConfig,
    pub sequences: HashMap<String, u64>,
    pub refreshed_namespaces: Vec<String>,
    pub failed_namespaces: Vec<String>,
    pub covers_all_namespaces: bool,
}

/// Exercise the production full-load boundary orchestration from external
/// integration tests with a scripted [`CpFullLoadSource`]. Runs at the
/// maximum per-phase budget (the default SQL pool's and MongoDB's).
#[doc(hidden)]
pub async fn load_full_config_multi_with_sequence_for_test(
    db: &(impl CpFullLoadSource + ?Sized),
    namespaces: &[String],
    previous: &GatewayConfig,
    previous_sequences: &HashMap<String, u64>,
    scope: &CpScope,
    mesh_authority: Option<&str>,
    mesh_sequence_floor: u64,
) -> Result<CpFullLoadSequenceOutcomeForTest, CpFullReloadError> {
    let (outcome, sequences) = load_full_config_multi_with_sequence(
        db,
        namespaces,
        previous,
        previous_sequences,
        scope,
        mesh_authority,
        mesh_sequence_floor,
        CP_NAMESPACE_LOAD_CONCURRENCY_MAX,
    )
    .await?;
    let covers_all_namespaces = cp_full_reload_covers_all_namespaces(
        &outcome.rejected_namespaces,
        &outcome.failed_namespaces,
    );
    Ok(CpFullLoadSequenceOutcomeForTest {
        config: outcome.config,
        sequences,
        refreshed_namespaces: outcome.refreshed_namespaces,
        failed_namespaces: outcome.failed_namespaces,
        covers_all_namespaces,
    })
}

/// External-test view of the CP multi-namespace incremental poll.
///
/// Not `Debug`: `IncrementalResult` carries consumer credentials.
#[doc(hidden)]
pub struct CpIncrementalMultiLoadOutcomeForTest {
    pub result: IncrementalResult,
    pub next_sequences: HashMap<String, u64>,
    pub load_failures: Vec<(String, String)>,
}

/// Exercise the production multi-namespace incremental poll from external
/// integration tests with a scripted [`CpIncrementalLoadSource`].
#[doc(hidden)]
pub async fn load_incremental_config_multi_for_test(
    db: &(impl CpIncrementalLoadSource + ?Sized),
    namespaces: &[String],
    after_sequences: &HashMap<String, u64>,
    concurrency: usize,
) -> Result<CpIncrementalMultiLoadOutcomeForTest, anyhow::Error> {
    let load = load_incremental_config_multi(db, namespaces, after_sequences, concurrency).await?;
    Ok(CpIncrementalMultiLoadOutcomeForTest {
        result: load.result,
        next_sequences: load.next_sequences,
        load_failures: load.load_failures,
    })
}

/// CAS-publish a DB-authored snapshot after re-merging the independently owned
/// K8s overlay. Retries when a concurrent reconciler update lands in the
/// compose→store window (#2982 / #2984).
pub(crate) fn cas_publish_db_snapshot_with_k8s_overlay(
    config_arc: &ArcSwap<GatewayConfig>,
    overlay_slot: &K8sOverlaySlot,
    db_config: GatewayConfig,
) -> Arc<GatewayConfig> {
    let mut old_config = config_arc.load();
    loop {
        let composed = compose_db_with_k8s_overlay(&db_config, overlay_slot);
        let new_config = Arc::new(composed);
        let previous = config_arc.compare_and_swap(&*old_config, new_config.clone());
        if Arc::ptr_eq(&*old_config, &*previous) {
            return new_config;
        }
        old_config = previous;
    }
}

/// Apply per-namespace incremental partitions onto `base`, validating each
/// namespace independently so one invalid tenant cannot freeze the others
/// (#2983). Rejected namespaces keep their prior resources in the composed view.
///
/// Two-phase by design. The healthy path applies every partition to a single
/// candidate and runs the same combined rejecting contract the CP has always
/// used, so a normal poll tick still costs exactly one `GatewayConfig` clone.
/// Only when that combined view is rejected does the per-namespace isolation
/// pass run, which necessarily clones once per namespace.
pub(crate) fn compose_incremental_partitions(
    base: &GatewayConfig,
    partitions: &HashMap<String, IncrementalResult>,
) -> PartitionComposeOutcome {
    let cluster_domain = effective_k8s_cluster_domain();
    compose_incremental_partitions_with_cluster_domain(base, partitions, &cluster_domain)
}

/// Share a composed candidate without the spare capacity applying the delta
/// left in it. Removals keep the capacity of the removed rows and one added row
/// can double it, and the published snapshot lives until the next change.
fn into_published_snapshot(mut config: GatewayConfig) -> Arc<GatewayConfig> {
    config.proxies.shrink_to_fit();
    config.consumers.shrink_to_fit();
    config.plugin_configs.shrink_to_fit();
    config.upstreams.shrink_to_fit();
    Arc::new(config)
}

fn try_compose_combined_incremental_partitions_with_cluster_domain(
    base: &GatewayConfig,
    partitions: &HashMap<String, IncrementalResult>,
    namespaces: &[String],
    cluster_domain: &str,
) -> Option<PartitionComposeOutcome> {
    let mut candidate = base.clone();
    apply_incremental_partitions_to_config_snapshot(
        &mut candidate,
        namespaces.iter().filter_map(|ns| partitions.get(ns)),
    );
    candidate.normalize_fields();
    collect_rejecting_cp_incremental_errors_with_cluster_domain(
        &candidate,
        namespaces,
        cluster_domain,
    )
    .is_empty()
    .then(|| PartitionComposeOutcome {
        config: into_published_snapshot(candidate),
        accepted: partitions.clone(),
        rejected: Vec::new(),
    })
}

pub(crate) fn compose_incremental_partitions_with_cluster_domain(
    base: &GatewayConfig,
    partitions: &HashMap<String, IncrementalResult>,
    cluster_domain: &str,
) -> PartitionComposeOutcome {
    // Deterministic order for stable tests / logs.
    let mut namespaces: Vec<String> = partitions.keys().cloned().collect();
    namespaces.sort();

    // Scoped so the combined candidate is released before the isolation pass
    // starts cloning again.
    if let Some(outcome) = try_compose_combined_incremental_partitions_with_cluster_domain(
        base,
        partitions,
        &namespaces,
        cluster_domain,
    ) {
        return outcome;
    }

    // Isolation pass: a namespace's rejecting validators only ever read that
    // namespace's view, so applying one partition at a time and validating the
    // filtered view attributes the failure to the namespace that caused it.
    let mut working = base.clone();
    let mut accepted = HashMap::new();
    let mut rejected = Vec::new();
    for ns in &namespaces {
        let Some(delta) = partitions.get(ns) else {
            continue;
        };
        let mut candidate = working.clone();
        apply_incremental_to_config(&mut candidate, delta.clone());
        candidate.normalize_fields();
        let namespace_view = CpGrpcServer::filter_config_to_namespace(&candidate, ns);
        let errors = collect_rejecting_runtime_config_errors_with_cluster_domain(
            &namespace_view,
            cluster_domain,
        );
        if errors.is_empty() {
            working = candidate;
            accepted.insert(ns.clone(), delta.clone());
        } else {
            for message in &errors {
                error!(
                    namespace = %sanitize_startup_scalar(ns),
                    "CP incremental config rejected for namespace: {}",
                    sanitize_startup_cause(message, &[])
                );
            }
            rejected.push((ns.clone(), errors));
        }
    }

    PartitionComposeOutcome {
        config: into_published_snapshot(working),
        accepted,
        rejected,
    }
}

/// Not `Debug`: holds `IncrementalResult` (consumer credentials) and a
/// `GatewayConfig`, neither of which may reach a log line.
pub(crate) struct PartitionComposeOutcome {
    /// Shared with the `ArcSwap` once published, so publication does not copy
    /// the configuration again.
    pub config: Arc<GatewayConfig>,
    pub accepted: HashMap<String, IncrementalResult>,
    pub rejected: Vec<(String, Vec<String>)>,
}

/// CAS-publish a composed incremental update. On CAS failure, re-compose from
/// the fresh base so a concurrent K8s reconciler overlay is not reverted
/// (#2984).
pub(crate) fn cas_publish_incremental_partitions(
    config_arc: &ArcSwap<GatewayConfig>,
    partitions: &HashMap<String, IncrementalResult>,
    last_change_sequences: &HashMap<String, u64>,
) -> PartitionComposeOutcome {
    let cluster_domain = effective_k8s_cluster_domain();
    cas_publish_incremental_partitions_with_cluster_domain(
        config_arc,
        partitions,
        last_change_sequences,
        &cluster_domain,
    )
}

pub(crate) fn cas_publish_incremental_partitions_with_cluster_domain(
    config_arc: &ArcSwap<GatewayConfig>,
    partitions: &HashMap<String, IncrementalResult>,
    last_change_sequences: &HashMap<String, u64>,
    cluster_domain: &str,
) -> PartitionComposeOutcome {
    let mut old_config = config_arc.load();
    loop {
        let mut outcome = compose_incremental_partitions_with_cluster_domain(
            old_config.as_ref(),
            partitions,
            cluster_domain,
        );
        if outcome.accepted.is_empty() {
            return outcome;
        }
        // Issue #2473: advance the CP snapshot's authoritative mesh revision
        // only through partitions that passed validation and are about to be
        // committed. Each partition carries its namespace's durable cursor;
        // a rejected far-future partition must not advance the published
        // watermark past content the CP never accepted.
        //
        // Issue #4130: per-namespace sequence locks mean a newly committed
        // cursor in one namespace can be lower than another namespace's
        // already-published id. Replace that namespace's previous contribution
        // in the published sum rather than taking max of the accepted cursors.
        //
        // Issue #3611: `advance_change_log_sequence` refuses a Kubernetes-domain
        // revision. A K8s-controller CP's mesh block comes wholly from the K8s
        // overlay, so a database change cursor describes none of it and must
        // never move its sequence — in either direction.
        if let Some(current_revision) = old_config.mesh_revision.as_ref() {
            let mut revision = current_revision.clone();
            let mut mesh_sequence = current_revision.sequence;
            for (namespace, delta) in &outcome.accepted {
                let previous = last_change_sequences.get(namespace).copied().unwrap_or(0);
                mesh_sequence = mesh_sequence
                    .saturating_sub(previous)
                    .saturating_add(delta.sequence_cursor);
            }
            revision.advance_change_log_sequence(mesh_sequence);
            // Not shared yet, so this edits in place and copies nothing.
            Arc::make_mut(&mut outcome.config).mesh_revision = Some(revision);
        }
        let previous = config_arc.compare_and_swap(&*old_config, Arc::clone(&outcome.config));
        if Arc::ptr_eq(&*old_config, &*previous) {
            return outcome;
        }
        old_config = previous;
    }
}

/// Advance the cursors an incremental publication covers: accepted namespaces,
/// and namespaces that loaded with no changes at all. A REJECTED namespace is
/// in `partitions` and not in `accepted`, so it keeps its cursor and the next
/// poll retries the same rows (#2983).
///
/// Nothing moves when no namespace was accepted, because nothing was published.
fn advance_published_change_sequences(
    last_change_sequences: &mut HashMap<String, u64>,
    next_sequences: &HashMap<String, u64>,
    partitions: &HashMap<String, IncrementalResult>,
    accepted: &HashMap<String, IncrementalResult>,
) {
    if accepted.is_empty() {
        return;
    }
    for (namespace, sequence) in next_sequences {
        if accepted.contains_key(namespace) || !partitions.contains_key(namespace) {
            last_change_sequences.insert(namespace.clone(), *sequence);
        }
    }
}

fn merge_refreshed_change_sequences(
    last_change_sequences: &mut HashMap<String, u64>,
    refreshed: HashMap<String, u64>,
) {
    for (namespace, sequence) in refreshed {
        last_change_sequences.insert(namespace, sequence);
    }
}

/// Build the typed rejection marker for a set of per-namespace validation
/// rejections, or `None` when there are none.
///
/// Pure constructor: every caller already emits the per-namespace `error!`
/// line at the point of rejection, so this must not log again per poll tick.
fn namespace_rejection_error(rejected_namespaces: &[(String, String)]) -> Option<anyhow::Error> {
    if rejected_namespaces.is_empty() {
        return None;
    }
    let errors: Vec<String> = rejected_namespaces
        .iter()
        .map(|(namespace, message)| format!("namespace {namespace:?}: {message}"))
        .collect();
    Some(
        ConfigValidationRejection {
            backend: "CP",
            errors,
        }
        .into_anyhow(),
    )
}

/// Settle the config-rejection signal after a CP full reload that may have
/// covered only some namespaces (#2983).
///
/// Only a reload that refreshed EVERY polled namespace may clear
/// `config_rejected` — issue #2158 keeps an accepted full reload as the single
/// clearing site precisely because it is the only thing that re-reads the whole
/// snapshot from the backend. A namespace rejected by validation raises the
/// typed rejection (backend reachable, admin stays writable for in-band
/// repair); a namespace whose load merely failed leaves any standing signal
/// untouched so a partial reload is never mistaken for proof of a clean
/// snapshot.
async fn settle_full_reload_rejection_state(
    source_freshness: &crate::grpc::configsync_lifecycle::CpConfigSourceFreshness,
    db: &Arc<dyn DatabaseBackend>,
    db_available: &AtomicBool,
    config_rejected: &AtomicBool,
    rejected_namespaces: &[(String, String)],
    failed_namespaces: &[String],
    context: &str,
) {
    // A namespace whose load failed is serving cached configuration: its DPs
    // see that CP-source staleness even though other namespaces loaded
    // (issue #7639).
    source_freshness.record_namespace_load_failures(failed_namespaces.iter().map(String::as_str));
    if let Some(rejection) = namespace_rejection_error(rejected_namespaces) {
        crate::modes::record_config_validation_rejection(
            db,
            db_available,
            config_rejected,
            &rejection,
            context,
        )
        .await;
        return;
    }
    if !failed_namespaces.is_empty() {
        warn!(
            context,
            failed_namespaces = %sanitize_startup_scalar(failed_namespaces.join(",")),
            "CP full reload could not refresh every namespace; serving last-known-good for the \
             remainder and leaving any standing config-rejection signal in place"
        );
        return;
    }
    crate::modes::clear_config_rejected_after_accepted_full_reload(config_rejected, context);
}

/// Classify a full reload's coverage for the gateway-trust publication
/// boundary (#3727).
///
/// A namespace that was REJECTED kept its previous generation, and one whose
/// load merely FAILED was not re-read at all, so neither can be said to have
/// resolved a standing trust refusal. Both make the publication partial: the
/// accepted namespaces still publish and count, but the bounded failure reason
/// stands until a reload covers everything. This deliberately mirrors
/// [`settle_full_reload_rejection_state`]'s rule for `config_rejected`.
fn trust_publication_scope(
    rejected_namespaces: &[(String, String)],
    failed_namespaces: &[String],
) -> TrustPublicationScope {
    if rejected_namespaces.is_empty() && failed_namespaces.is_empty() {
        TrustPublicationScope::Complete
    } else {
        TrustPublicationScope::Partial
    }
}

/// Whether a CP full reload refreshed every namespace cleanly so a pending
/// `force_full_reload` after a reconnect/failover may be cleared.
///
/// A partial reload leaves failed or rejected namespaces on their pre-reconnect
/// cursors, which may exceed a replacement database's sequence space. Keeping
/// `force_full_reload` armed ensures subsequent ticks keep retrying a full
/// reload until every namespace holds an accepted snapshot and cursor from the
/// active topology.
pub(crate) fn cp_full_reload_covers_all_namespaces(
    rejected_namespaces: &[(String, String)],
    failed_namespaces: &[String],
) -> bool {
    rejected_namespaces.is_empty() && failed_namespaces.is_empty()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpFailoverFullReloadOutcome {
    RecoveredComplete,
    RecoveredPartial,
    MigrationGateBlocked,
    ValidationRejected,
    ConnectivityUnavailable,
}

#[allow(clippy::too_many_arguments)]
async fn attempt_cp_failover_full_reload(
    source_freshness: &crate::grpc::configsync_lifecycle::CpConfigSourceFreshness,
    db_poll: &Arc<dyn DatabaseBackend>,
    db_url_for_reconnect: &str,
    nslist: &[String],
    config_poll: &Arc<ArcSwap<GatewayConfig>>,
    poll_scope: &CpScope,
    poll_mesh_config_authority: Option<&str>,
    db_available_poll: &Arc<AtomicBool>,
    config_rejected_poll: &Arc<AtomicBool>,
    poll_auto_apply_plugin_migrations: bool,
    plugin_migrations_need_reconcile: &mut bool,
    force_full_reload: &mut Option<FullReloadReason>,
    last_polled_namespaces: &mut Vec<String>,
    last_change_sequences: &mut HashMap<String, u64>,
    rejected_delta_tracker: &mut CpRejectedDeltaTracker,
    publication_gate_poll: &CpPublicationGate,
    overlay_poll: &K8sOverlaySlot,
    poll_broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
    dp_registry_poll: &crate::grpc::cp_server::DpNodeRegistry,
    mesh_update_tx: &tokio::sync::broadcast::Sender<crate::grpc::mesh_server::MeshConfigBroadcast>,
    mesh_registry_poll: &crate::grpc::mesh_registry::MeshNodeRegistry,
    poll_slow_threshold_ms: Option<u64>,
    namespace_load_concurrency: usize,
    database_delta_poll_metrics_for_poll: &crate::modes::database::DatabaseDeltaPollMetrics,
    reconnect_failure_warning: &str,
) -> CpFailoverFullReloadOutcome {
    match db_poll.try_failover_reconnect(db_url_for_reconnect).await {
        Ok(_url) => {
            // A replacement pool is now active: force full reload until every
            // namespace has an accepted snapshot and sequence cursor from this
            // topology, so no namespace can poll incrementally using a stale
            // cursor from the replaced database.
            *force_full_reload = Some(FullReloadReason::DatabaseFailover);
            *plugin_migrations_need_reconcile = true;
            db_available_poll.store(false, Ordering::Relaxed);
            match load_full_config_multi_with_sequence(
                db_poll.as_ref(),
                nslist,
                config_poll.load_full().as_ref(),
                last_change_sequences,
                poll_scope,
                poll_mesh_config_authority,
                published_mesh_sequence(config_poll),
                namespace_load_concurrency,
            )
            .await
            {
                Ok((outcome, sequences)) => {
                    if !reconcile_plugin_migrations_after_cp_reconnect(
                        db_poll,
                        db_available_poll,
                        poll_auto_apply_plugin_migrations,
                        plugin_migrations_need_reconcile,
                        "database failover",
                    )
                    .await
                    {
                        return CpFailoverFullReloadOutcome::MigrationGateBlocked;
                    }
                    let complete = cp_full_reload_covers_all_namespaces(
                        &outcome.rejected_namespaces,
                        &outcome.failed_namespaces,
                    );
                    if complete {
                        *force_full_reload = None;
                    }
                    db_available_poll.store(true, Ordering::Relaxed);
                    *last_polled_namespaces = nslist.to_vec();
                    merge_refreshed_change_sequences(last_change_sequences, sequences);
                    rejected_delta_tracker.record_accepted();
                    publish_cp_full_reload(
                        publication_gate_poll,
                        config_poll.as_ref(),
                        overlay_poll,
                        outcome.config,
                        &outcome.refreshed_namespaces,
                        trust_publication_scope(
                            &outcome.rejected_namespaces,
                            &outcome.failed_namespaces,
                        ),
                        poll_broadcasts,
                        dp_registry_poll,
                        poll_scope,
                        mesh_update_tx,
                        mesh_registry_poll,
                        poll_slow_threshold_ms,
                    );
                    settle_full_reload_rejection_state(
                        source_freshness,
                        db_poll,
                        db_available_poll,
                        config_rejected_poll,
                        &outcome.rejected_namespaces,
                        &outcome.failed_namespaces,
                        "failover full reload",
                    )
                    .await;
                    info!(
                        "Configuration reloaded from database (failover) and pushed to DPs and mesh nodes"
                    );
                    if complete {
                        CpFailoverFullReloadOutcome::RecoveredComplete
                    } else {
                        CpFailoverFullReloadOutcome::RecoveredPartial
                    }
                }
                Err(e3) => {
                    if crate::modes::is_poll_validation_rejection(&e3.error) {
                        record_full_reload_rejection_namespace_failures(source_freshness, &e3);
                        if !reconcile_plugin_migrations_after_cp_reconnect(
                            db_poll,
                            db_available_poll,
                            poll_auto_apply_plugin_migrations,
                            plugin_migrations_need_reconcile,
                            "validation-rejected database failover load",
                        )
                        .await
                        {
                            return CpFailoverFullReloadOutcome::MigrationGateBlocked;
                        }
                        crate::modes::record_config_validation_rejection(
                            db_poll,
                            db_available_poll,
                            config_rejected_poll,
                            &e3.error,
                            "failover full reload",
                        )
                        .await;
                        database_delta_poll_metrics_for_poll.record_poll_failure(
                            crate::modes::database::DatabasePollFailureReason::ValidationRejected,
                        );
                        CpFailoverFullReloadOutcome::ValidationRejected
                    } else {
                        warn!("Authoritative primary failover reload also failed (serving cached)");
                        CpFailoverFullReloadOutcome::ConnectivityUnavailable
                    }
                }
            }
        }
        Err(_) => {
            warn!("{reconnect_failure_warning}");
            CpFailoverFullReloadOutcome::ConnectivityUnavailable
        }
    }
}

/// Publish a DB full-reload snapshot with K8s overlay re-merge + CAS, then
/// broadcast only namespaces that successfully refreshed (#2982 / #2983 / #2984).
///
/// Commit and emissions run inside one [`CpPublicationGate`] section so a
/// concurrent K8s reconcile can neither observe a committed-but-unbroadcast
/// snapshot nor slip its own newer full snapshot in front of this one's
/// broadcasts.
///
/// When `refreshed_namespaces` is empty, nothing is committed or broadcast —
/// callers still settle rejection/failure state from the load outcome, and
/// subscribers keep last-known-good.
///
/// `trust_scope` says whether this reload covered every namespace it polled.
/// A reload that left a rejected or unreachable namespace on last-known-good
/// must not clear the standing gateway-trust failure while publishing the
/// namespaces that did load — see [`TrustPublicationScope`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_cp_full_reload(
    publication_gate: &CpPublicationGate,
    config_arc: &ArcSwap<GatewayConfig>,
    overlay_slot: &K8sOverlaySlot,
    db_config: GatewayConfig,
    refreshed_namespaces: &[String],
    trust_scope: TrustPublicationScope,
    broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
    dp_registry: &crate::grpc::cp_server::DpNodeRegistry,
    cp_scope: &CpScope,
    mesh_update_tx: &tokio::sync::broadcast::Sender<crate::grpc::mesh_server::MeshConfigBroadcast>,
    mesh_registry: &crate::grpc::mesh_registry::MeshNodeRegistry,
    slow_threshold_ms: Option<u64>,
) {
    if refreshed_namespaces.is_empty() {
        return;
    }
    // `loaded_at` is stamped before the first namespace's snapshot queries.
    let load = std::time::Duration::try_from(
        crate::time_compat::UtcTimestamp::now() - db_config.loaded_at,
    )
    .unwrap_or_default();
    let resources = db_config.proxies.len()
        + db_config.consumers.len()
        + db_config.plugin_configs.len()
        + db_config.upstreams.len();
    let publish_started = std::time::Instant::now();
    publication_gate.publish(move || {
        let published =
            cas_publish_db_snapshot_with_k8s_overlay(config_arc, overlay_slot, db_config);
        // The ACTUAL publication boundary: the snapshot is now live in the
        // `ArcSwap` and is about to be broadcast. Trust acceptance is recorded
        // here rather than inside each namespace's database load, which still
        // had validation, overlay composition, and this swap ahead of it
        // (issue #3727).
        //
        // The unpartitioned file/overlay slot is passed in because the
        // per-namespace ambiguity refusal is resolved BELOW this point, during
        // `broadcast_namespace_update`. Without it this counter would claim a
        // successful trust publication for a generation whose every database
        // record the projection was about to refuse. That slot is one value
        // compared against every namespace, so the refusal is all-or-nothing
        // and a genuinely accepted multi-namespace generation still counts once.
        crate::config::gateway_trust::record_trust_generation_published_scoped(
            &published.gateway_trust_bundles,
            published.trust_bundles.as_deref(),
            crate::time_compat::UtcTimestamp::now()
                .unix_timestamp()
                .max(0) as u64,
            trust_scope,
        );
        for namespace in refreshed_namespaces {
            CpGrpcServer::broadcast_namespace_update(
                broadcasts,
                namespace,
                published.as_ref(),
                dp_registry,
                cp_scope,
            );
        }
        MeshGrpcServer::broadcast_full_with_registry(mesh_update_tx, published, mesh_registry);
    });
    crate::modes::database::log_config_change_applied(
        crate::modes::database::ConfigChangeStages {
            path: "full reload",
            trigger: "control plane",
            resources,
            sequence: None,
            load,
            apply: publish_started.elapsed(),
            write_to_live: None,
        },
        slow_threshold_ms,
    );
}

/// Union of exactly the accepted per-namespace deltas.
///
/// Mesh subscribers are not namespace-partitioned, so they receive one merged
/// delta — never a rejected namespace's rows.
///
/// The delta carries the committed snapshot's own mesh sequence. A mesh stream
/// advances its base to this cursor, and that base was stamped with the sum of
/// every namespace's cursor (issue #4130). The cursor of the changed namespace
/// is below that sum when several namespaces exist, so it would leave the
/// revision unchanged and the data plane would quarantine the new content as
/// divergent. A Kubernetes-domain revision never takes a change-log cursor.
fn union_accepted_deltas(
    outcome: &PartitionComposeOutcome,
    committed_revision: Option<&MeshConfigRevision>,
    sequence_cursor: u64,
    poll_timestamp: crate::time_compat::UtcTimestamp,
) -> IncrementalResult {
    let sequence_cursor = committed_revision
        .filter(|revision| !revision.is_kubernetes_authority())
        .map(|revision| revision.sequence)
        .or_else(|| {
            outcome
                .accepted
                .values()
                .map(|delta| delta.sequence_cursor)
                .max()
        })
        .unwrap_or(sequence_cursor);
    let mut union = IncrementalResult {
        added_or_modified_proxies: Vec::new(),
        removed_proxy_ids: Vec::new(),
        added_or_modified_consumers: Vec::new(),
        removed_consumer_ids: Vec::new(),
        added_or_modified_plugin_configs: Vec::new(),
        removed_plugin_config_ids: Vec::new(),
        added_or_modified_upstreams: Vec::new(),
        removed_upstream_ids: Vec::new(),
        sequence_cursor,
        poll_timestamp,
    };
    for delta in outcome.accepted.values() {
        let delta = delta.clone();
        union
            .added_or_modified_proxies
            .extend(delta.added_or_modified_proxies);
        union.removed_proxy_ids.extend(delta.removed_proxy_ids);
        union
            .added_or_modified_consumers
            .extend(delta.added_or_modified_consumers);
        union
            .removed_consumer_ids
            .extend(delta.removed_consumer_ids);
        union
            .added_or_modified_plugin_configs
            .extend(delta.added_or_modified_plugin_configs);
        union
            .removed_plugin_config_ids
            .extend(delta.removed_plugin_config_ids);
        union
            .added_or_modified_upstreams
            .extend(delta.added_or_modified_upstreams);
        union
            .removed_upstream_ids
            .extend(delta.removed_upstream_ids);
    }
    union
}

/// CAS-publish the accepted incremental partitions and emit their per-namespace
/// DP deltas plus the mesh union delta inside one [`CpPublicationGate`] section.
///
/// This is the dangerous half of the ordering problem: the commit here is a
/// *delta* while the reconciler's publication is a *full* snapshot. If a
/// reconciler full computed before this commit were emitted after these deltas,
/// subscribers would apply it last and silently erase the delta they had just
/// accepted, even though `config_arc` still contains it.
///
/// Emissions are skipped exactly when nothing was committed: an all-rejected
/// compose leaves the `ArcSwap` untouched, so there is no publication to order.
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_cp_incremental(
    publication_gate: &CpPublicationGate,
    config_arc: &ArcSwap<GatewayConfig>,
    partitions: &HashMap<String, IncrementalResult>,
    version: &str,
    sequence_cursor: u64,
    poll_timestamp: crate::time_compat::UtcTimestamp,
    broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
    dp_registry: &crate::grpc::cp_server::DpNodeRegistry,
    cp_scope: &CpScope,
    mesh_update_tx: &tokio::sync::broadcast::Sender<crate::grpc::mesh_server::MeshConfigBroadcast>,
    mesh_registry: &crate::grpc::mesh_registry::MeshNodeRegistry,
    last_change_sequences: &HashMap<String, u64>,
) -> PartitionComposeOutcome {
    let cluster_domain = effective_k8s_cluster_domain();
    publish_cp_incremental_with_cluster_domain(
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
        last_change_sequences,
        &cluster_domain,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_cp_incremental_with_cluster_domain(
    publication_gate: &CpPublicationGate,
    config_arc: &ArcSwap<GatewayConfig>,
    partitions: &HashMap<String, IncrementalResult>,
    version: &str,
    sequence_cursor: u64,
    poll_timestamp: crate::time_compat::UtcTimestamp,
    broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
    dp_registry: &crate::grpc::cp_server::DpNodeRegistry,
    cp_scope: &CpScope,
    mesh_update_tx: &tokio::sync::broadcast::Sender<crate::grpc::mesh_server::MeshConfigBroadcast>,
    mesh_registry: &crate::grpc::mesh_registry::MeshNodeRegistry,
    last_change_sequences: &HashMap<String, u64>,
    cluster_domain: &str,
) -> PartitionComposeOutcome {
    publication_gate.publish(|| {
        let pre_config = config_arc.load_full();
        let outcome = cas_publish_incremental_partitions_with_cluster_domain(
            config_arc,
            partitions,
            last_change_sequences,
            cluster_domain,
        );
        if outcome.accepted.is_empty() {
            return outcome;
        }
        let committed_config = config_arc.load_full();

        // Broadcast only accepted partitions (#2983). When ordinary ConfigSync
        // projection changes a namespace's pre- or post-update snapshot (e.g.
        // stripping a coexisting producer GAMMA root proxy on `/`), send the
        // committed projected `FULL_SNAPSHOT` so connected ordinary DPs
        // converge to the exact same config as a fresh subscriber without
        // rejecting the delta.
        for (namespace, namespace_delta) in &outcome.accepted {
            if CpGrpcServer::config_sync_projection_changes_namespace(&pre_config, namespace)
                || CpGrpcServer::config_sync_projection_changes_namespace(
                    &committed_config,
                    namespace,
                )
            {
                CpGrpcServer::broadcast_namespace_update(
                    broadcasts,
                    namespace,
                    &committed_config,
                    dp_registry,
                    cp_scope,
                );
            } else {
                CpGrpcServer::broadcast_namespace_delta(
                    broadcasts,
                    namespace,
                    namespace_delta,
                    version,
                    dp_registry,
                    // Resource deltas say nothing about trust. A trust rotation or
                    // revocation escalates to a full reload
                    // (`IncrementalFullReloadReason::GatewayTrustBundleChanges`) and
                    // is published as a FULL_SNAPSHOT whose side channel carries the
                    // complete new state, so an incremental tick must leave the
                    // subscriber's applied trust untouched (issue #3727).
                    crate::config::gateway_trust::GatewayTrustPublication::Unchanged,
                    cp_scope,
                );
            }
        }

        let mesh_delta = union_accepted_deltas(
            &outcome,
            committed_config.mesh_revision.as_ref(),
            sequence_cursor,
            poll_timestamp,
        );
        MeshGrpcServer::broadcast_delta_with_registry(
            mesh_update_tx,
            mesh_delta,
            version,
            committed_config,
            mesh_registry,
        );
        outcome
    })
}

/// Resolve the mesh config ORDERING DOMAIN this control plane advertises
/// (issue #2473).
///
/// The domain is the durable config store, not the process: every CP replica
/// polling the same database sees the same `config_changes` sequences, so they
/// must advertise the same authority for a mesh data plane to compare their
/// slices at all. `FERRUM_MESH_CONFIG_AUTHORITY_ID` lets operators name it
/// explicitly — and, critically, lets a deliberate source reset (restore from
/// backup, migration to a new store) be published as a NEW domain instead of
/// silently rewinding sequence numbers inside the old one.
///
/// Returns `None` when the Kubernetes CRD controller is enabled. That CP still
/// publishes a revision — see [`resolve_k8s_mesh_config_authority`] — but from
/// the Kubernetes ordering domain, not from the change log: on such a CP the
/// mesh block is authored ENTIRELY by the K8s overlay (database full loads clear
/// `mesh` and re-merge it from the overlay slot, #2982), so the change-log
/// cursor describes no part of the mesh snapshot and must not stamp it.
fn resolve_mesh_config_authority(env_config: &EnvConfig) -> Option<String> {
    if env_config.k8s_controller_enabled {
        return None;
    }
    let authority = env_config.mesh_config_authority_id.as_str();
    if authority.is_empty() {
        return None;
    }
    Some(authority.to_string())
}

/// Resolve the Kubernetes mesh config ORDERING DOMAIN this control plane
/// advertises (issue #3611).
///
/// The domain is the Kubernetes API server's `resourceVersion` space — etcd's
/// cluster-global revision counter — which every CP replica watching the same
/// cluster observes identically. It is deliberately a DIFFERENT domain from the
/// change-log one: a database `config_changes` sequence and an etcd revision are
/// unrelated numbers, and a data plane must never compare them. The reserved
/// `k8s` name is enforced at both ends by `EnvConfig::validate`, which refuses a
/// change-log CP that claims it.
///
/// `FERRUM_MESH_CONFIG_AUTHORITY_ID` stays the single disable switch (empty
/// disables revision publication on either domain);
/// `FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID` qualifies the Kubernetes domain so an
/// operator can name a NEW one after an etcd restore-from-backup — the one event
/// that can rewind `resourceVersion` inside a cluster — or distinguish two
/// clusters whose CPs one data plane lists in `FERRUM_DP_CP_GRPC_URLS`.
fn resolve_k8s_mesh_config_authority(env_config: &EnvConfig) -> Option<String> {
    if !env_config.k8s_controller_enabled {
        return None;
    }
    if env_config.mesh_config_authority_id.is_empty() {
        return None;
    }
    Some(crate::modes::mesh::revision::kubernetes_authority(
        env_config.mesh_config_k8s_authority_id.as_str(),
    ))
}

/// Stamp the derived, CP-in-memory-only mesh config revision onto a snapshot.
///
/// `None` authority clears the field so an unsequenced snapshot can never
/// inherit a stale revision from whatever it replaced.
/// Highest mesh config revision sequence this CP has already published, or `0`
/// before the first stamped snapshot.
fn published_mesh_sequence(config: &ArcSwap<GatewayConfig>) -> u64 {
    config
        .load()
        .mesh_revision
        .as_ref()
        .map_or(0, |revision| revision.sequence)
}

fn stamp_mesh_revision(config: &mut GatewayConfig, authority: Option<&str>, sequence: u64) {
    config.mesh_revision = authority.map(|authority| MeshConfigRevision::new(authority, sequence));
}

fn prepare_cp_full_snapshot(mut config: GatewayConfig) -> Result<GatewayConfig, anyhow::Error> {
    config.normalize_fields();
    reject_invalid_cp_full_snapshot(&config)?;
    Ok(config)
}

fn reject_invalid_cp_full_snapshot(config: &GatewayConfig) -> Result<(), anyhow::Error> {
    let validation_errors = collect_rejecting_runtime_config_errors(config);
    if validation_errors.is_empty() {
        return Ok(());
    }

    for message in &validation_errors {
        error!(
            "CP full config rejected: {}",
            crate::startup::sanitize_startup_cause(message, &[])
        );
    }
    // Return the typed marker (not a bare `anyhow::bail!`) so the CP poll loop
    // can distinguish this reachable-but-invalid snapshot from a connectivity
    // failure and keep the admin API writable for in-band repair (issue #2158).
    Err(ConfigValidationRejection {
        backend: "CP",
        errors: validation_errors,
    }
    .into_anyhow())
}

/// Run the rejecting runtime validators with the same namespace boundaries as
/// CP full loads. The CP keeps a merged snapshot in memory, but configuration
/// uniqueness is defined per namespace.
///
/// `namespaces` are the ones the delta changed. Every validator reads only its
/// own namespace's view, so the others are already-published content that this
/// delta cannot affect; constructing their plugins again (and compiling their
/// patterns) would make one namespace's edit cost as much as all of them.
#[cfg(test)]
fn collect_rejecting_cp_incremental_errors(
    config: &GatewayConfig,
    namespaces: &[String],
) -> Vec<String> {
    let cluster_domain = effective_k8s_cluster_domain();
    collect_rejecting_cp_incremental_errors_with_cluster_domain(config, namespaces, &cluster_domain)
}

fn collect_rejecting_cp_incremental_errors_with_cluster_domain(
    config: &GatewayConfig,
    namespaces: &[String],
    cluster_domain: &str,
) -> Vec<String> {
    let mut present_namespaces = namespaces.to_vec();
    present_namespaces.extend(namespaces_referenced_by_config(config));
    if normalize_namespace_list(&present_namespaces).len() <= 1 {
        return collect_rejecting_runtime_config_errors_with_cluster_domain(config, cluster_domain);
    }

    let mut errors = Vec::new();
    for namespace in normalize_namespace_list(namespaces) {
        let namespace_config = CpGrpcServer::filter_config_to_namespace(config, &namespace);
        errors.extend(
            collect_rejecting_runtime_config_errors_with_cluster_domain(
                &namespace_config,
                cluster_domain,
            )
            .into_iter()
            .map(|error| format!("namespace {namespace:?}: {error}")),
        );
    }
    errors
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CpRejectedDeltaDecision {
    consecutive: u64,
    should_escalate: bool,
}

/// Tracks repeated CP delta rejections so validator asymmetries cannot wedge
/// distribution indefinitely. Sequence maps identify the effective batch:
/// when new durable changes arrive, at least one namespace cursor changes and
/// the rejection count restarts.
struct CpRejectedDeltaTracker {
    rejected_sequences: Option<HashMap<String, u64>>,
    consecutive: u64,
    full_reload_threshold: u64,
}

impl CpRejectedDeltaTracker {
    fn new(full_reload_threshold: u64) -> Self {
        Self {
            rejected_sequences: None,
            consecutive: 0,
            full_reload_threshold: full_reload_threshold.max(1),
        }
    }

    fn record_rejection(
        &mut self,
        next_sequences: &HashMap<String, u64>,
    ) -> CpRejectedDeltaDecision {
        if self.rejected_sequences.as_ref() == Some(next_sequences) {
            self.consecutive = self.consecutive.saturating_add(1);
        } else {
            self.rejected_sequences = Some(next_sequences.clone());
            self.consecutive = 1;
        }

        CpRejectedDeltaDecision {
            consecutive: self.consecutive,
            should_escalate: self.consecutive >= self.full_reload_threshold
                && (self.consecutive - self.full_reload_threshold)
                    .is_multiple_of(self.full_reload_threshold),
        }
    }

    fn record_accepted(&mut self) {
        self.rejected_sequences = None;
        self.consecutive = 0;
    }
}

/// Partition an `IncrementalResult` by `namespace`, returning a delta for
/// each namespace that has at least one changed or removed resource.
///
/// Resources are matched by their `namespace` field. Removal keys carry
/// namespace end-to-end so deletions route without a pre-delete id lookup.
fn partition_incremental_by_namespace(
    result: IncrementalResult,
) -> std::collections::HashMap<String, IncrementalResult> {
    use std::collections::HashMap;

    let mut buckets: HashMap<String, IncrementalResult> = HashMap::new();
    let poll_timestamp = result.poll_timestamp;
    let sequence_cursor = result.sequence_cursor;

    let make_empty = |ts: crate::time_compat::UtcTimestamp| IncrementalResult {
        added_or_modified_proxies: Vec::new(),
        removed_proxy_ids: Vec::new(),
        added_or_modified_consumers: Vec::new(),
        removed_consumer_ids: Vec::new(),
        added_or_modified_plugin_configs: Vec::new(),
        removed_plugin_config_ids: Vec::new(),
        added_or_modified_upstreams: Vec::new(),
        removed_upstream_ids: Vec::new(),
        sequence_cursor,
        poll_timestamp: ts,
    };

    for p in result.added_or_modified_proxies {
        buckets
            .entry(p.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .added_or_modified_proxies
            .push(p);
    }
    for c in result.added_or_modified_consumers {
        buckets
            .entry(c.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .added_or_modified_consumers
            .push(c);
    }
    for pc in result.added_or_modified_plugin_configs {
        buckets
            .entry(pc.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .added_or_modified_plugin_configs
            .push(pc);
    }
    for u in result.added_or_modified_upstreams {
        buckets
            .entry(u.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .added_or_modified_upstreams
            .push(u);
    }
    for key in result.removed_proxy_ids {
        buckets
            .entry(key.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .removed_proxy_ids
            .push(key);
    }
    for key in result.removed_consumer_ids {
        buckets
            .entry(key.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .removed_consumer_ids
            .push(key);
    }
    for key in result.removed_plugin_config_ids {
        buckets
            .entry(key.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .removed_plugin_config_ids
            .push(key);
    }
    for key in result.removed_upstream_ids {
        buckets
            .entry(key.namespace.clone())
            .or_insert_with(|| make_empty(poll_timestamp))
            .removed_upstream_ids
            .push(key);
    }

    buckets
}

pub async fn run(
    env_config: EnvConfig,
    shutdown_tx: crate::overload::ShutdownSender,
) -> Result<(), anyhow::Error> {
    let effective_url = env_config
        .effective_db_url()
        .map_err(anyhow::Error::msg)?
        .unwrap_or_else(|| "sqlite://ferrum.db".to_string());
    let failover_urls = env_config
        .effective_db_failover_urls()
        .map_err(anyhow::Error::msg)?;
    let effective_replica_url = env_config
        .effective_db_read_replica_url()
        .map_err(anyhow::Error::msg)?;
    let db_type = env_config.db_type.as_deref().unwrap_or("sqlite");

    // Resolve the CP's namespace scope BEFORE the store is built. Empty
    // `FERRUM_CP_NAMESPACES` keeps the pre-T2-A single-namespace behavior; `*`
    // makes the CP cluster-wide; a CSV pins it to an explicit set. The scope
    // determines which DPs may subscribe, which namespaces the polling loop
    // loads, and — resolved here — which namespaces the store refuses to delete
    // or rename away.
    let cp_scope = CpScope::from_env(&env_config.cp_namespaces, &env_config.namespace);

    // Namespaces this CP is configured to serve (issue #3955). `Single`/`Set`
    // contribute their explicit names because `resolve_polled_namespaces` keeps
    // polling exactly those forever: renaming or deleting one would leave the
    // CP polling a namespace that no longer exists and every DP subscribed to
    // it converging to empty configuration until the process restarted.
    // `CpScope::All` is dynamic and contributes nothing beyond
    // `FERRUM_NAMESPACE`, so a cluster-wide CP does not freeze every discovered
    // tenant. Applied to the store below, before it becomes
    // `Arc<dyn DatabaseBackend>` and therefore no longer mutable.
    let protected_namespaces: Vec<String> = {
        let mut names = cp_scope.explicit_namespaces().unwrap_or_default();
        names.push(env_config.namespace.clone());
        names
    };

    // SQL admin-read replica to dial in the background once the store is
    // shared (see below); `None` when unset, suppressed, or MongoDB.
    let mut startup_replica_url: Option<String> = None;

    // Build the database backend — SQL (sqlx) or MongoDB depending on FERRUM_DB_TYPE
    let db: Box<dyn DatabaseBackend> = match db_type {
        "mongodb" => {
            let mut store = crate::config::mongo_store::MongoStore::connect_with_failover(
                &effective_url,
                &env_config.mongo_database,
                env_config.mongo_app_name.as_deref(),
                env_config.mongo_replica_set.as_deref(),
                env_config.mongo_auth_mechanism.as_deref(),
                env_config.mongo_server_selection_timeout_seconds,
                env_config.mongo_connect_timeout_seconds,
                env_config.db_tls_enabled(),
                env_config.db_tls_ca_cert_path.as_deref(),
                env_config.db_tls_client_cert_path.as_deref(),
                env_config.db_tls_client_key_path.as_deref(),
                env_config.mongodb_tls_allows_invalid_certs(),
                &failover_urls,
            )
            .await?;
            store.set_slow_query_threshold(env_config.db_slow_query_threshold_ms);
            store.set_full_load_page_size(env_config.db_full_load_page_size);
            store.set_cert_expiry_warning_days(env_config.tls_cert_expiry_warning_days);
            store.set_backend_allow_ips(env_config.backend_allow_ips.clone());
            store.set_failover_allow_writes(env_config.db_failover_allow_writes);
            // Resolved CP scope + FERRUM_NAMESPACE (issue #3955): the
            // namespaces admin DELETE/rename-away protects. Applied here so no
            // request-time code re-reads the process environment and bypasses
            // config precedence.
            store.set_protected_namespaces(&protected_namespaces);
            let retention_policy = crate::admin::audit::AuditRetentionPolicy {
                retention_days: env_config.audit_retention_days,
                max_rows_per_namespace: env_config.audit_retention_max_rows,
            };
            retention_policy.log_if_enabled();
            store.set_audit_retention_policy(retention_policy);
            store.run_migrations().await?;
            Box::new(store)
        }
        _ => {
            let pool_config = DbPoolConfig {
                max_connections: env_config.db_pool_max_connections,
                min_connections: env_config.db_pool_min_connections,
                acquire_timeout_seconds: env_config.db_pool_acquire_timeout_seconds,
                idle_timeout_seconds: env_config.db_pool_idle_timeout_seconds,
                max_lifetime_seconds: env_config.db_pool_max_lifetime_seconds,
                connect_timeout_seconds: env_config.db_pool_connect_timeout_seconds,
                statement_timeout_seconds: env_config.db_pool_statement_timeout_seconds,
            };
            let mut store = DatabaseStore::connect_with_failover(
                db_type,
                &effective_url,
                &failover_urls,
                pool_config,
            )
            .await?;
            store.set_slow_query_threshold(env_config.db_slow_query_threshold_ms);
            store.set_full_load_page_size(env_config.db_full_load_page_size);
            store.set_cert_expiry_warning_days(env_config.tls_cert_expiry_warning_days);
            store.set_backend_allow_ips(env_config.backend_allow_ips.clone());
            store.set_failover_allow_writes(env_config.db_failover_allow_writes);
            // Resolved CP scope + FERRUM_NAMESPACE (issue #3955): the
            // namespaces admin DELETE/rename-away protects. Applied here so no
            // request-time code re-reads the process environment and bypasses
            // config precedence.
            store.set_protected_namespaces(&protected_namespaces);
            let retention_policy = crate::admin::audit::AuditRetentionPolicy {
                retention_days: env_config.audit_retention_days,
                max_rows_per_namespace: env_config.audit_retention_max_rows,
            };
            retention_policy.log_if_enabled();
            store.set_audit_retention_policy(retention_policy);

            // The admin-read replica is never authoritative, so it is dialed in
            // the background below instead of delaying the primary load; admin
            // reads use primary until its pool is published.
            if let Some(ref replica_url) = effective_replica_url {
                store.set_read_replica_url(replica_url);
                if store.read_replica_suppressed() {
                    info!("Read replica configured but suppressed until primary failback");
                } else {
                    startup_replica_url = Some(replica_url.clone());
                }
            }
            Box::new(store)
        }
    };
    let db: Arc<dyn DatabaseBackend> = Arc::from(db);
    // Single-flight guard shared with the poll task, so its first tick cannot
    // double-dial while the startup replica connect is in flight.
    let replica_reconnect_in_flight = Arc::new(AtomicBool::new(false));
    if let Some(replica_url) = startup_replica_url {
        crate::modes::spawn_admin_read_replica_reconnect(
            db.clone(),
            replica_url,
            replica_reconnect_in_flight.clone(),
            "startup",
            None,
        );
    }
    let db_tls_reload_handle = crate::modes::db_tls_reload::start_db_tls_reload_task(
        env_config.clone(),
        db.clone(),
        Some(shutdown_tx.subscribe()),
    );

    // Custom-plugin migrations: warn on pending, opt-in auto-apply.
    crate::modes::handle_startup_plugin_migrations(
        &db,
        env_config.auto_apply_plugin_migrations,
        "cp",
    )
    .await?;

    info!("CP mode: serving {}", cp_scope_for_log(&cp_scope));
    if cp_scope.namespace_claim_required(env_config.cp_require_namespace_claim) {
        info!(
            "CP namespace authorization requires JWT `ns` claims for ConfigSync, MeshConfigSync, and xDS streams"
        );
    }
    // The REST admin plane engages the same tenancy boundary as the gRPC config
    // plane (issue #4529). A multi-namespace scope authorizes no bearer against
    // every tenant it serves, so `GET /backup` (which serialises consumer
    // credentials) and `POST /restore` must not accept a token that the gRPC
    // plane would already refuse. Derived once here and carried into
    // `AdminState.admin_require_namespace_claim` below.
    let admin_namespace_claim_required =
        cp_scope.namespace_claim_required(env_config.admin_require_namespace_claim);
    if admin_namespace_claim_required && !env_config.admin_require_namespace_claim {
        info!(
            "Admin namespace-scoped routes require a JWT `ns` claim because this CP serves multiple namespaces (FERRUM_CP_NAMESPACES); admin tokens without an `ns` claim are refused on those routes"
        );
    }

    // Discover the initial namespace list. For `Single`/`Set` this is the
    // explicit set; for `All` we query the DB and re-discover on every poll
    // cycle so newly created namespaces are picked up automatically.
    let polled_namespaces =
        resolve_polled_namespaces(db.as_ref(), &cp_scope, &env_config.namespace, None, None).await;
    if matches!(cp_scope, CpScope::All) {
        info!(
            "CP scope=All: discovered {} namespace(s) at startup: [{}]",
            polled_namespaces.len(),
            sanitize_startup_scalar(polled_namespaces.join(", "))
        );
    }

    // Ordering domain for mesh config revisions (issue #2473). Resolved once at
    // startup so every snapshot this CP publishes — startup load, poll delta,
    // full reload — advertises the same authority.
    let mesh_config_authority = resolve_mesh_config_authority(&env_config);
    let empty_previous = GatewayConfig::default();
    // Per-phase namespace-load budget: sized from the SQL pool (fixed for
    // MongoDB) so concurrent namespace loads cannot starve one another or admin
    // traffic of pooled connections. Used by startup and every poll phase.
    let namespace_load_concurrency =
        cp_namespace_load_concurrency(db_type, env_config.db_pool_max_connections);
    let (full_load, initial_change_sequences) = load_full_config_multi_with_sequence(
        db.as_ref(),
        &polled_namespaces,
        &empty_previous,
        &HashMap::new(),
        &cp_scope,
        mesh_config_authority.as_deref(),
        0,
        namespace_load_concurrency,
    )
    .await
    .map_err(|err| err.error)?;
    // Startup fails CLOSED. Per-namespace isolation (#2983) exists so a broken
    // tenant cannot freeze *distribution of a last-known-good snapshot* for the
    // others — at startup there is no last-known-good snapshot, so a namespace
    // that did not load would be published as an EMPTY tenant: every route 404s
    // and mesh subscribers see zero AuthorizationPolicies (mesh_authz allows
    // when no ALLOW rules exist). Refuse to start instead.
    if !full_load.rejected_namespaces.is_empty() || !full_load.failed_namespaces.is_empty() {
        let mut details: Vec<String> = full_load
            .rejected_namespaces
            .iter()
            .map(|(namespace, message)| format!("namespace {namespace:?} rejected: {message}"))
            .collect();
        details.extend(
            full_load
                .failed_namespaces
                .iter()
                .map(|namespace| format!("namespace {namespace:?}: initial full load failed")),
        );
        anyhow::bail!(
            "CP startup aborted: {} of {} namespace(s) failed the initial full config load, and \
             there is no last-known-good snapshot to serve them from: {}",
            details.len(),
            polled_namespaces.len().max(1),
            details.join("; ")
        );
    }
    let config = full_load.config;
    info!(
        "CP mode: loaded {} proxies, {} consumers, {} plugins, {} upstreams across {} namespace(s)",
        config.proxies.len(),
        config.consumers.len(),
        config.plugin_configs.len(),
        config.upstreams.len(),
        polled_namespaces.len(),
    );

    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    // The startup full load is already validated and becomes the CP's live
    // snapshot at this ArcSwap construction. Poll-time full reloads record at
    // `publish_cp_full_reload`, but a restarted replica with no subsequent DB
    // change would otherwise advertise an empty trust publication forever.
    {
        let published = config_arc.load_full();
        crate::config::gateway_trust::record_trust_generation_published(
            &published.gateway_trust_bundles,
            published.trust_bundles.as_deref(),
            crate::time_compat::UtcTimestamp::now()
                .unix_timestamp()
                .max(0) as u64,
        );
    }
    // Independently owned K8s overlay slot shared by the reconciler (writer)
    // and the DB poll loop (reader/composer). Empty until the first accepted
    // reconcile; full DB reloads re-merge through this slot (#2982).
    let k8s_overlay_slot = empty_k8s_overlay_slot();
    // Shared by the two CP config writers (DB poll loop + K8s reconciler) so
    // commit order and DP/mesh broadcast order are the same order.
    let publication_gate = CpPublicationGate::new();
    crate::runtime_metrics::global().configure(
        env_config.status_counts_max_entries,
        env_config.runtime_metrics_pool_tracking_enabled,
        env_config.runtime_metrics_status_tracking_enabled,
        env_config.runtime_metrics_cache_ttl_ms,
    );

    // Resolve how inbound CP/DP tokens are verified, and what each credential
    // is allowed to reach (advisory GHSA-3f2j-wwqw-grmg).
    //
    // A trust bundle binds every verification credential to a namespace
    // allow-list in *control-plane* configuration, so a token's `ns` claim can
    // only narrow it. The legacy fleet-wide secret supplies no such binding —
    // it is the same value handed to the data planes being authorized — so a
    // multi-namespace CP refuses to start with it. There is deliberately no
    // unsafe override.
    let (grpc_secret, cp_dp_verifier) = match env_config.cp_dp_grpc_trust_bundle_path.as_deref() {
        Some(path) => {
            // The effective fleet secret is threaded in so a bound credential
            // backed by it is refused rather than silently re-creating the
            // advisory (GHSA-3f2j-wwqw-grmg). It is used for comparison only
            // and is never rendered.
            let fleet_secret = env_config.cp_dp_grpc_jwt_secret.as_deref();
            let bundle = CpDpTrustBundle::load_from_path(path, fleet_secret).map_err(|e| {
                anyhow::anyhow!("FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH could not be loaded: {e}")
            })?;
            // Warn (not fail) on a served namespace no credential can reach:
            // it is a real rollout gap, but refusing to start would make adding
            // a tenant a two-step outage. The reload worker repeats the same
            // check on every accepted change.
            if let Some(namespaces) = cp_scope.explicit_namespaces() {
                crate::grpc::cp_trust::warn_unbound_served_namespaces(&bundle, &namespaces);
            }
            // The legacy secret stays optional here: with a trust bundle
            // configured it is no longer an authorization input, and CP mode
            // mints nothing with it. Every server builder below is seeded with
            // it purely so the builders' seeded shape stays uniform; the
            // shared reloadable verifier store replaces that seed before any
            // request is served. An absent secret therefore leaves the seed
            // empty, which `CpDpVerifier::with_decoding_key` refuses outright
            // rather than verifying against an empty HS256 key.
            //
            // In particular this is NOT the cross-cluster remote-discovery
            // minting key. That minting happens on a mesh-mode node
            // (`modes::mesh` → `multicluster::fetch_remote_slice`).
            // `FERRUM_MESH_CLUSTER_AUDIENCE` on a control plane is the
            // *receiving* side's identity — it selects the audience policy this
            // CP requires of inbound remote-discovery subscriptions, which the
            // trust bundle verifies on its own. See the log below.
            let seed_secret = env_config.cp_dp_grpc_jwt_secret.clone().unwrap_or_default();
            (seed_secret, CpDpVerifier::TrustBundle(bundle))
        }
        None => {
            let secret = match env_config.cp_dp_grpc_jwt_secret.clone() {
                Some(secret) if !secret.is_empty() => secret,
                _ => {
                    return Err(anyhow::anyhow!(
                        "FERRUM_CP_DP_GRPC_JWT_SECRET must be set and non-empty in control plane \
                         mode unless FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH is configured. Without \
                         either, any client can forge valid gRPC authentication tokens."
                    ));
                }
            };
            (secret.clone(), CpDpVerifier::SharedSecret(secret))
        }
    };
    cp_dp_verifier
        .validate_for_scope(cp_scope.requires_namespace_claim_by_default())
        .map_err(|e| anyhow::anyhow!(e))?;
    info!(
        "CP/DP gRPC namespace authorization source: {}",
        cp_dp_verifier.describe()
    );
    // Published, bounded trust-reload health (issue #3813). The status is
    // created only when a bundle is actually watched: without a watcher there
    // is no reload to be degraded by, and a permanently blocked admission gate
    // that nothing can clear would be strictly worse than none.
    let trust_reload_interval = Duration::from_secs(env_config.secret_refresh_interval_seconds);
    let trust_status = match env_config.cp_dp_grpc_trust_bundle_path.as_deref() {
        Some(_) => {
            let max_stale = env_config.cp_dp_trust_max_stale();
            if max_stale.is_zero() {
                warn!(
                    "FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE=true: this control plane will keep \
                     authorizing under its last accepted trust generation for as long as every \
                     reload keeps failing. A credential removed from the bundle stays usable \
                     until a valid reload lands or the process restarts. Alert on \
                     ferrum_cp_dp_trust_degraded and ferrum_cp_dp_trust_reload_worker_stalled."
                );
            }
            let status_hmac_key = env_config.admin_jwt_secret.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "FERRUM_ADMIN_JWT_SECRET must be set to publish a replica-stable CP/DP trust \
                     generation identifier; an unkeyed digest is not a substitute"
                )
            })?;
            if status_hmac_key.len() < crate::config::types::MIN_JWT_SECRET_LENGTH {
                return Err(anyhow::anyhow!(
                    "FERRUM_ADMIN_JWT_SECRET must be at least {} characters to publish a \
                     replica-stable CP/DP trust generation identifier; an unkeyed digest is not \
                     a substitute",
                    crate::config::types::MIN_JWT_SECRET_LENGTH
                ));
            }
            let status = Arc::new(
                crate::grpc::cp_trust_health::CpDpTrustReloadStatus::watching(
                    max_stale,
                    env_config.cp_dp_trust_allow_unbounded_stale,
                    trust_reload_interval,
                    status_hmac_key.as_bytes(),
                    &cp_dp_verifier.configuration_fingerprint(),
                ),
            );
            crate::grpc::cp_trust_health::install(status)
        }
        None => crate::grpc::cp_trust_health::disabled_status(),
    };
    let cp_dp_verifier =
        Arc::new(CpDpVerifierStore::new(cp_dp_verifier).with_trust_status(trust_status.clone()));
    let max_stream_lifetime = Duration::from_secs(env_config.cp_grpc_max_stream_lifetime_seconds);
    let trust_bundle_reload_handle = env_config.cp_dp_grpc_trust_bundle_path.clone().map(|path| {
        crate::grpc::cp_trust::spawn_trust_bundle_reload(
            path,
            env_config.cp_dp_grpc_jwt_secret.clone(),
            cp_dp_verifier.clone(),
            cp_scope.explicit_namespaces(),
            trust_reload_interval,
            trust_status,
            shutdown_tx.subscribe(),
        )
    });

    // Create gRPC server with shared DP node registry. The expected JWT
    // issuer and namespace are threaded in from EnvConfig: DPs must mint
    // tokens with the same `iss` value and advertise the same namespace, or
    // the CP rejects them before streaming any config.
    let dp_registry = Arc::new(crate::grpc::cp_server::DpNodeRegistry::new());
    let mesh_slice_drift = Arc::new(crate::grpc::mesh_slice_drift::MeshSliceDriftRegistry::new());
    let mesh_registry = Arc::new(
        crate::grpc::mesh_registry::MeshNodeRegistry::new().with_drift(mesh_slice_drift.clone()),
    );
    let stream_admission_limits = env_config.xds_admission_limits();
    let mut unbounded_stream_scopes = stream_admission_limits.unbounded_scope_names();
    if !env_config.xds_enabled {
        unbounded_stream_scopes.retain(|name| *name != "FERRUM_XDS_FIRST_REQUEST_TIMEOUT_SECONDS");
    }
    if unbounded_stream_scopes.is_empty() {
        info!(
            max_total_streams = %sanitize_startup_scalar(stream_admission_limits.max_total_streams),
            max_streams_per_namespace = %sanitize_startup_scalar(stream_admission_limits.max_streams_per_namespace),
            max_streams_per_principal = %sanitize_startup_scalar(stream_admission_limits.max_streams_per_principal),
            max_streams_per_node = %sanitize_startup_scalar(stream_admission_limits.max_streams_per_node),
            max_active_nodes = %sanitize_startup_scalar(stream_admission_limits.max_active_nodes),
            max_node_id_bytes = %sanitize_startup_scalar(stream_admission_limits.max_node_id_bytes),
            first_request_timeout_seconds = %sanitize_startup_scalar(stream_admission_limits.first_request_timeout.as_secs()),
            "Shared CP gRPC configuration-stream admission budgets active"
        );
    } else {
        warn!(
            unbounded_scopes = %unbounded_stream_scopes.join(", "),
            "CP gRPC configuration-stream admission has unbounded (0) budgets: one \
             authenticated bearer can exhaust control-plane tasks, channels, and snapshot \
             memory by cycling node ids. Set finite values for production."
        );
    }
    let stream_admission =
        crate::grpc::admission::CpGrpcAdmissionController::new(stream_admission_limits);
    // Shared flag: DB polling loop sets this to false when the database is
    // unreachable, causing the admin API to reject writes early and preserve
    // the cached config until the DB recovers. Created before the gRPC server
    // because every ConfigSync frame reports it to the DPs (issue #7639).
    let db_available = Arc::new(AtomicBool::new(true));
    let config_source_freshness = Arc::new(
        crate::grpc::configsync_lifecycle::CpConfigSourceFreshness::new(
            db_available.clone(),
            Duration::from_secs(env_config.db_poll_interval),
        ),
    );
    let grpc_server = CpGrpcServer::builder(config_arc.clone(), grpc_secret.clone())
        .channel_capacity(env_config.cp_broadcast_channel_capacity)
        .admission(stream_admission.clone())
        .registry(dp_registry.clone())
        .verifier_store(cp_dp_verifier.clone())
        .max_stream_lifetime(max_stream_lifetime)
        .expected_issuer(env_config.cp_dp_grpc_jwt_issuer.clone())
        .scope(cp_scope.clone())
        .require_ns_claim(env_config.cp_require_namespace_claim)
        .real_ip_header(env_config.real_ip_header.clone())
        // Subscribe streams capture snapshot coverage under the same gate
        // both config writers publish through (issue #6163).
        .publication_gate(publication_gate.clone())
        .config_source_freshness(config_source_freshness.clone())
        .build();
    let broadcasts = grpc_server.broadcasts();
    let (mesh_grpc_server, mesh_update_tx) =
        MeshGrpcServer::builder(config_arc.clone(), grpc_secret.clone())
            .channel_capacity(env_config.cp_broadcast_channel_capacity)
            .admission(stream_admission.clone())
            .registry(mesh_registry.clone())
            .drift(mesh_slice_drift.clone())
            .verifier_store(cp_dp_verifier.clone())
            .max_stream_lifetime(max_stream_lifetime)
            .expected_issuer(env_config.cp_dp_grpc_jwt_issuer.clone())
            .namespace(env_config.namespace.clone())
            .scope(cp_scope.clone())
            .require_ns_claim(env_config.cp_require_namespace_claim)
            .sidecar_enforced(env_config.mesh_sidecar_enforced)
            .sidecar_enforced_dry_run(env_config.mesh_sidecar_enforced_dry_run)
            .sidecar_identity_narrowing(env_config.mesh_sidecar_identity_narrowing)
            .cluster_domain(env_config.k8s_cluster_domain.clone())
            .cluster_audience(env_config.mesh_cluster_audience.clone())
            .build();
    match env_config.mesh_cluster_audience.as_deref() {
        Some(audience) => info!(
            cluster_audience = %sanitize_startup_scalar(audience),
            "Cross-cluster mesh remote discovery enabled: MeshSubscribe remote-discovery \
             subscriptions must present a JWT bound to this cluster's audience"
        ),
        None => info!(
            "FERRUM_MESH_CLUSTER_AUDIENCE is unset: this control plane refuses cross-cluster \
             mesh remote-discovery MeshSubscribe subscriptions (ordinary local mesh \
             subscriptions are unaffected). Set it to the identifier peer clusters use in \
             RemoteCluster.name to serve them."
        ),
    }
    let xds_server = if env_config.xds_enabled {
        info!("FERRUM_XDS_ENABLED=true — mounting xDS ADS on the CP gRPC listener");
        Some(
            XdsAdsServer::with_sidecar_enforcement(
                config_arc.clone(),
                // ADS reads every namespace through `with_namespace_broadcasts`
                // below and never subscribes to this constructor sender, so it
                // is a detached placeholder rather than a namespace channel.
                tokio::sync::broadcast::channel(1).0,
                grpc_secret,
                env_config.cp_dp_grpc_jwt_issuer.clone(),
                env_config.namespace.clone(),
                env_config.xds_stream_channel_capacity,
                env_config.mesh_sidecar_enforced,
            )
            .with_sidecar_enforcement_dry_run(env_config.mesh_sidecar_enforced_dry_run)
            .with_sidecar_identity_narrowing(env_config.mesh_sidecar_identity_narrowing)
            .with_cluster_domain(env_config.k8s_cluster_domain.clone())
            .with_verifier_store(cp_dp_verifier.clone())
            .with_max_stream_lifetime(max_stream_lifetime)
            .with_scope(cp_scope.clone())
            .with_require_namespace_claim(env_config.cp_require_namespace_claim)
            .with_namespace_broadcasts(broadcasts.clone())
            .with_admission_controller(
                crate::xds::XdsAdmissionController::from_shared(stream_admission.clone()),
            ),
        )
    } else {
        None
    };

    // Build TLS hardening policy from environment
    // Shared with `ferrum-edge validate` so env TLS/security surfaces cannot
    // drift between the two commands (issue #2976).
    let tls_policy = startup_security::load_tls_policy(&env_config)?;
    let crls = startup_security::load_crls_from_env(&env_config)?;
    let admin_allowed_cidrs = Arc::new(startup_security::load_admin_allowed_cidrs(&env_config)?);
    let metrics_auth = Arc::new(startup_security::load_metrics_auth(&env_config)?);

    // Start separate listeners for Admin API (HTTP and HTTPS)
    let admin_http_addr: SocketAddr = env_config.admin_socket_addr(env_config.admin_http_port);
    let jwt_manager = create_jwt_manager_from_env()
        .map_err(|e| anyhow::anyhow!("Failed to create JWT manager: {}", e))?;

    let startup_ready = Arc::new(AtomicBool::new(false));
    // Sticky serving-degradation flag: set true (never unset) if the gRPC serve
    // future exits with an error after startup. `/health` reports not-ready when
    // this is set OR `startup_ready` is false, so a serve failure that lands
    // between the gRPC start signal and the main task's `startup_ready.store(true)`
    // below is not re-masked by that store.
    let serving_degraded = Arc::new(AtomicBool::new(false));
    // Raised by the poll loop when a full config load is rejected by the
    // runtime-config validation contract (reachable backend, invalid snapshot).
    // Distinct from `db_available`: the CP is a writer, so admin stays writable
    // to repair the offending resource in-band (issue #2158). Cleared only by an
    // accepted authoritative full reload. CP startup fails fast on an invalid
    // initial snapshot, so this starts `false`.
    let config_rejected = Arc::new(AtomicBool::new(false));

    let reserved_ports = env_config.reserved_gateway_ports();
    // Shared admin connection limiter (plaintext + HTTPS listeners share one
    // management-plane cap, independent of the data-plane FERRUM_MAX_CONNECTIONS).
    let admin_conn_limiter = Arc::new(admin::AdminConnLimiter::new_with_ipv6_prefix(
        env_config.admin_max_connections,
        env_config.admin_max_connections_per_ip,
        env_config.per_ip_ipv6_prefix,
    ));
    // Start durable audit delivery now (issue #2421): discovery, adoption of
    // records abandoned by a prior process generation, and replay must not wait
    // for a later mutation to lazily spawn the worker. A process that receives
    // no new mutations still has to drain the backlog it inherited.
    crate::admin::audit::start_delivery(env_config.admin_audit_enabled, db.clone());
    // Age retention must also reach namespaces that stop receiving audit
    // events; insert-path pruning alone never revisits them.
    let audit_retention_sweep_handle = crate::admin::audit::start_retention_sweep(
        env_config.audit_retention_days,
        db.clone(),
        shutdown_tx.subscribe(),
    );

    crate::admin::tls_management::set_process_env_config(Arc::new(env_config.clone()));
    // Committed admin writes wake this process's database poll loop. Other CP
    // replicas and direct database writers still wait for the periodic tick.
    let admin_write_wake = Arc::new(ConfigChangeWakeSignal::new());
    let admin_state = AdminState {
        db: Some(db.clone()),
        jwt_manager,
        cached_config: Some(config_arc.clone()),
        proxy_state: None,
        mode: "cp".into(),
        read_only: env_config.admin_read_only,
        admin_audit_enabled: env_config.admin_audit_enabled,
        admin_audit_fallback_dir: None,
        admin_require_namespace_claim: admin_namespace_claim_required,
        startup_ready: Some(startup_ready.clone()),
        serving_degraded: Some(serving_degraded.clone()),
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_available.clone()),
        config_rejected: Some(config_rejected.clone()),
        admin_restore_max_body_size_mib: env_config.admin_restore_max_body_size_mib,
        admin_spec_max_body_size_mib: env_config.admin_spec_max_body_size_mib,
        reserved_ports: reserved_ports.clone(),
        stream_proxy_bind_address: env_config.stream_proxy_bind_address.clone(),
        admin_allowed_cidrs: admin_allowed_cidrs.clone(),
        metrics_auth: metrics_auth.clone(),
        cached_db_health: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        db_health_refresh: Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: Some(dp_registry.clone()),
        mesh_registry: Some(mesh_registry.clone()),
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: env_config.http_header_read_timeout_seconds,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: env_config.frontend_tls_handshake_timeout_seconds,
        admin_request_limits: crate::admin::AdminRequestLimits::from_env_config(&env_config),
        backend_allow_ips: env_config.backend_allow_ips.clone(),
        external_ref_policy: std::sync::Arc::new(env_config.admin_spec_external_ref_policy.clone()),
        external_ref_loader: std::sync::Arc::new(
            crate::admin::api_specs::DefaultExternalDocumentLoader {
                egress: env_config.backend_allow_ips.clone(),
                dns_cache: None,
            },
        ),
        runtime_config_apply: Some(AdminWriteApply::Wake {
            scope: Arc::new(cp_scope.clone()),
            signal: admin_write_wake.clone(),
        }),
    };
    // Clone admin_state before the HTTP listener moves it, so we can reuse
    // the same JwtManager instance for the HTTPS listener (instead of calling
    // create_jwt_manager_from_env() a second time).
    let admin_state_for_https = admin_state.clone();
    let admin_shutdown = shutdown_tx.subscribe();
    let mut startup_signals = Vec::new();

    // Admin HTTP listener (disabled when port is 0)
    let admin_http_handle = if env_config.admin_http_port != 0 {
        let admin_http_limiter = admin_conn_limiter.clone();
        let (admin_http_started_tx, admin_http_started_rx) = tokio::sync::oneshot::channel();
        startup_signals.push(("CP admin HTTP listener".to_string(), admin_http_started_rx));
        let admin_http_startup_ready = startup_ready.clone();
        let admin_http_serving_degraded = serving_degraded.clone();
        Some(tokio::spawn(async move {
            info!(
                "Starting Admin HTTP listener on {}",
                sanitize_startup_scalar(crate::secrets::report_listener_addr(
                    "FERRUM_ADMIN_BIND_ADDRESS",
                    "FERRUM_ADMIN_HTTP_PORT",
                    &admin_http_addr.to_string(),
                ))
            );
            match admin::start_admin_listener_with_tls_and_signal(
                admin_http_addr,
                admin_state,
                admin_shutdown,
                None,
                Some(admin_http_started_tx),
                admin_http_limiter,
            )
            .await
            {
                Ok(()) => Ok(()),
                Err(e) => {
                    crate::startup::flip_ready_off_on_listener_failure(
                        &admin_http_startup_ready,
                        &admin_http_serving_degraded,
                        "CP admin HTTP listener",
                        &e,
                    );
                    Err(e.context("CP admin HTTP listener failed"))
                }
            }
        }))
    } else {
        info!(
            "{} — plaintext admin HTTP listener disabled",
            crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTP_PORT", "0")
        );
        None
    };

    // Admin HTTPS listener (only if TLS is configured and the port is not
    // disabled — port 0 is the repository-wide disable sentinel).
    let admin_https_handle = if env_config.admin_https_port == 0 {
        info!(
            "{} — admin HTTPS listener disabled",
            crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTPS_PORT", "0")
        );
        None
    } else if env_config.admin_https_listener_enabled() {
        let admin_https_addr: SocketAddr =
            env_config.admin_socket_addr(env_config.admin_https_port);
        let admin_https_shutdown = shutdown_tx.subscribe();

        // Load admin TLS configuration (shared with validate, issue #2976).
        let admin_tls_candidate = match startup_security::load_admin_tls_candidate(
            &env_config,
            &tls_policy,
            &crls,
            "Invalid admin TLS configuration",
        ) {
            Ok(candidate) => {
                if env_config.admin_tls_no_verify {
                    warn!(
                        "Admin TLS configuration loaded with certificate verification DISABLED (testing mode)"
                    );
                } else if env_config.admin_tls_client_ca_bundle_path.is_some() {
                    info!(
                        "Admin TLS configuration loaded with client certificate verification (HTTPS with mTLS available)"
                    );
                } else {
                    info!(
                        "Admin TLS configuration loaded without client certificate verification (HTTPS available)"
                    );
                }
                candidate
            }
            Err(e) => {
                error!(
                    "Failed to load admin TLS configuration: certificate, key, or client trust material could not be loaded"
                );
                return Err(e);
            }
        };

        let admin_tls_config = admin_tls_candidate.config;
        let admin_reload_handles = crate::modes::tls_reload::prepare_admin_frontend_tls(
            admin_tls_config.clone(),
            // Baseline from the exact load that produced `admin_tls_config`
            // (issue #3857), never from a second read of the client-CA source.
            Some(admin_tls_candidate.client_trust),
            &env_config,
            &tls_policy,
            &crls,
            Some(shutdown_tx.subscribe()),
        );
        if admin_reload_handles.watcher_handle.is_some() {
            info!("Frontend TLS live reload enabled for CP admin HTTPS");
        }
        let admin_tls_slot = admin_reload_handles.slot.clone();
        let admin_https_limiter = admin_conn_limiter.clone();
        let (admin_https_started_tx, admin_https_started_rx) = tokio::sync::oneshot::channel();
        startup_signals.push((
            "CP admin HTTPS listener".to_string(),
            admin_https_started_rx,
        ));
        let admin_https_startup_ready = startup_ready.clone();
        let admin_https_serving_degraded = serving_degraded.clone();

        Some(tokio::spawn(async move {
            info!(
                "Starting Admin HTTPS listener on {}",
                sanitize_startup_scalar(crate::secrets::report_listener_addr(
                    "FERRUM_ADMIN_BIND_ADDRESS",
                    "FERRUM_ADMIN_HTTPS_PORT",
                    &admin_https_addr.to_string(),
                ))
            );
            let result = if let Some(slot) = admin_tls_slot {
                admin::start_admin_listener_with_dynamic_tls_and_signal(
                    admin_https_addr,
                    admin_state_for_https,
                    admin_https_shutdown,
                    slot,
                    Some(admin_https_started_tx),
                    admin_https_limiter,
                )
                .await
            } else {
                admin::start_admin_listener_with_tls_and_signal(
                    admin_https_addr,
                    admin_state_for_https,
                    admin_https_shutdown,
                    Some(admin_tls_config),
                    Some(admin_https_started_tx),
                    admin_https_limiter,
                )
                .await
            };
            match result {
                Ok(()) => Ok(()),
                Err(e) => {
                    crate::startup::flip_ready_off_on_listener_failure(
                        &admin_https_startup_ready,
                        &admin_https_serving_degraded,
                        "CP admin HTTPS listener",
                        &e,
                    );
                    Err(e.context("CP admin HTTPS listener failed"))
                }
            }
        }))
    } else {
        info!("Admin TLS not configured - HTTPS listener disabled");
        None
    };
    if env_config.admin_http_port == 0 && !env_config.admin_https_listener_enabled() {
        warn!(
            "No admin API listeners are active — {} and admin HTTPS not configured or {}. The admin API is unreachable.",
            crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTP_PORT", "0"),
            crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTPS_PORT", "0")
        );
    }

    // gRPC listener (with optional TLS/mTLS, disabled when port is 0).
    // Resolution is shared with EnvConfig::validate() so the secure-by-default
    // plaintext gate (validate_cp_dp_grpc_transport_security) reasons about the
    // exact address this binds.
    let grpc_addr: SocketAddr = env_config
        .cp_grpc_socket_addr()
        .map_err(anyhow::Error::msg)?;

    let grpc_handle = if grpc_addr.port() != 0 {
        // Pre-authentication admission for the CP gRPC listener (advisory
        // GHSA-2xqr-7j7p-77qp). Built once here and shared by the plaintext
        // listener, the TLS/mTLS accept loop, and every certificate-reload
        // generation, so the cap is a property of the CP gRPC surface rather
        // than of one listener instance or one certificate.
        let grpc_conn_limiter = Arc::new(ConnLimiter::new_with_ipv6_prefix(
            env_config.cp_grpc_max_connections,
            env_config.cp_grpc_max_connections_per_ip,
            env_config.per_ip_ipv6_prefix,
        ));
        crate::plugins::prometheus_metrics::global_registry()
            .set_cp_grpc_conn_metrics(Arc::clone(&grpc_conn_limiter));
        if env_config.cp_grpc_max_connections == 0 {
            warn!(
                "SECURITY: {} disables the CP gRPC connection cap — an unauthenticated client can \
                 open sockets and withhold the TLS ClientHello until the process runs out of file \
                 descriptors. Set a positive bound in production.",
                crate::secrets::report_env_assignment("FERRUM_CP_GRPC_MAX_CONNECTIONS", "0")
            );
        } else {
            info!(
                max_connections = %sanitize_startup_scalar(env_config.cp_grpc_max_connections),
                max_connections_per_ip = %sanitize_startup_scalar(env_config.cp_grpc_max_connections_per_ip),
                "CP gRPC pre-authentication connection admission enabled"
            );
        }
        let grpc_tls_slot = if let (Some(_cert_path), Some(_key_path)) = (
            &env_config.cp_grpc_tls_cert_path,
            &env_config.cp_grpc_tls_key_path,
        ) {
            let tls_config = crate::modes::grpc_tls_reload::build_cp_grpc_server_tls_config(
                &env_config,
                &tls_policy,
                &crls,
            )
            .map_err(|e| anyhow::anyhow!("Invalid CP gRPC TLS configuration: {e}"))?;
            let reload_handles = crate::modes::grpc_tls_reload::prepare_cp_grpc_server_tls_reload(
                tls_config,
                Arc::new(env_config.clone()),
                tls_policy.clone(),
                crls.clone(),
                Some(shutdown_tx.subscribe()),
            );

            if reload_handles.watcher_handle.is_some() {
                info!("CP gRPC TLS live reload enabled");
            }
            if env_config.cp_grpc_tls_client_ca_path.is_some() {
                info!("CP gRPC TLS configured with mTLS; new handshakes use the active TLS slot");
            } else {
                warn!(
                    "SECURITY: CP gRPC TLS is configured WITHOUT client certificate verification \
                     (no FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH) — the only thing authenticating a Data \
                     Plane is its bearer JWT. Configure FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH to require \
                     DP client certificates (mTLS) for certificate-based DP identity in production."
                );
            }
            Some(reload_handles.slot)
        } else {
            if env_config.cp_grpc_tls_client_ca_path.is_some() {
                warn!(
                    "FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH is set but cert/key are missing — ignoring client CA"
                );
            }
            // EnvConfig::validate() has already refused a non-loopback plaintext
            // bind unless FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true, so reaching here
            // means either a loopback bind or an explicit operator opt-in. Either
            // way, surface a high-severity warning — DP JWTs and the full gateway
            // config travel unencrypted.
            let grpc_addr_shown = sanitize_startup_scalar(crate::secrets::report_env_field(
                "FERRUM_CP_GRPC_LISTEN_ADDR",
                &grpc_addr.to_string(),
            ));
            if grpc_addr.ip().is_loopback() {
                warn!(
                    "SECURITY: CP gRPC config sync is running in PLAINTEXT on loopback {grpc_addr_shown} \
                     — acceptable for local development only. DP authentication JWTs and the full \
                     gateway configuration are unencrypted. Configure FERRUM_CP_GRPC_TLS_CERT_PATH \
                     + FERRUM_CP_GRPC_TLS_KEY_PATH before exposing this CP off-host."
                );
            } else {
                warn!(
                    "SECURITY: CP gRPC config sync is running in PLAINTEXT on non-loopback \
                     {grpc_addr_shown} because FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true is set. DP \
                     authentication JWTs and the full gateway configuration are exposed UNENCRYPTED \
                     to the network and unprotected against MITM. Use TLS \
                     (FERRUM_CP_GRPC_TLS_CERT_PATH + FERRUM_CP_GRPC_TLS_KEY_PATH) in production."
                );
            }
            None
        };

        let grpc_listener = tokio::net::TcpListener::bind(grpc_addr).await?;
        info!(
            "CP gRPC server listening on {}",
            sanitize_startup_scalar(crate::secrets::report_env_field(
                "FERRUM_CP_GRPC_LISTEN_ADDR",
                &grpc_addr.to_string(),
            ))
        );
        let grpc_http2_max_concurrent_streams = env_config.server_http2_max_concurrent_streams;
        let grpc_http2_max_pending_accept_reset_streams =
            env_config.server_http2_max_pending_accept_reset_streams;
        let grpc_http2_max_local_error_reset_streams =
            env_config.server_http2_max_local_error_reset_streams;
        let (grpc_started_tx, grpc_started_rx) = tokio::sync::oneshot::channel();
        startup_signals.push(("CP gRPC listener".to_string(), grpc_started_rx));
        let mut grpc_shutdown = shutdown_tx.subscribe();
        let grpc_accept_shutdown = grpc_shutdown.clone();
        let grpc_tls_handshake_timeout_seconds = env_config.frontend_tls_handshake_timeout_seconds;
        let grpc_startup_ready = startup_ready.clone();
        let grpc_serving_degraded = serving_degraded.clone();
        let handle = tokio::spawn(async move {
            let builder = Server::builder()
                .max_concurrent_streams(Some(grpc_http2_max_concurrent_streams))
                .http2_max_pending_accept_reset_streams(Some(
                    grpc_http2_max_pending_accept_reset_streams,
                ))
                .http2_max_local_error_reset_streams(Some(grpc_http2_max_local_error_reset_streams))
                .http2_keepalive_interval(Some(std::time::Duration::from_secs(
                    crate::grpc::configsync_lifecycle::CONFIGSYNC_HTTP2_KEEPALIVE_INTERVAL_SECS,
                )))
                .http2_keepalive_timeout(Some(std::time::Duration::from_secs(
                    crate::grpc::configsync_lifecycle::CONFIGSYNC_HTTP2_KEEPALIVE_TIMEOUT_SECS,
                )));
            let shutdown_signal = async move {
                while !*grpc_shutdown.borrow() {
                    if grpc_shutdown.changed().await.is_err() {
                        return;
                    }
                }
                info!("CP gRPC server shutting down");
            };
            let incoming = if let Some(tls_slot) = grpc_tls_slot {
                cp_grpc_tls_incoming(
                    grpc_listener,
                    tls_slot,
                    grpc_accept_shutdown,
                    grpc_tls_handshake_timeout_seconds,
                    grpc_conn_limiter,
                )
            } else {
                cp_grpc_plain_incoming(grpc_listener, grpc_conn_limiter)
            };
            let _ = grpc_started_tx.send(());
            let router = builder
                .layer(crate::grpc::response_admission::FullConfigPermitLayer)
                .add_service(grpc_server.into_service())
                .add_service(mesh_grpc_server.into_service());
            let result = if let Some(xds_server) = xds_server {
                router
                    .add_service(xds_server.into_service())
                    .serve_with_incoming_shutdown(incoming, shutdown_signal)
                    .await
            } else {
                router
                    .serve_with_incoming_shutdown(incoming, shutdown_signal)
                    .await
            };
            match result {
                Ok(()) => Ok(()),
                Err(e) => {
                    // The gRPC serve future exited with an error, so this CP can no
                    // longer distribute config to data planes. Flip readiness back
                    // to not-ready so `/health` stops reporting `ready` instead of
                    // leaving a live-but-non-serving control plane. The CP listener
                    // monitor also observes this task exiting and triggers graceful
                    // shutdown; flipping readiness first keeps the probe honest
                    // during the teardown window. Returning Err surfaces the failure
                    // from control_plane::run so the process exits non-zero.
                    crate::startup::flip_ready_off_on_listener_failure(
                        &grpc_startup_ready,
                        &grpc_serving_degraded,
                        "CP gRPC server",
                        &e,
                    );
                    Err(anyhow::Error::new(e).context("CP gRPC server failed"))
                }
            }
        });

        Some(handle)
    } else {
        info!("CP gRPC listen port is 0 — gRPC listener disabled");
        drop(grpc_server); // consumed by the gRPC spawn when enabled
        drop(mesh_grpc_server); // consumed by the gRPC spawn when enabled
        drop(xds_server);
        None
    };
    wait_for_start_signals(startup_signals, Duration::from_secs(10)).await?;
    // Mark CP as ready — same rationale as database mode: the initial
    // `load_full_config()` proved DB connectivity and loaded a complete config.
    // The polling loop handles ongoing incremental updates, not initial readiness.
    // If the gRPC serve future already errored (racing this store), the sticky
    // `serving_degraded` flag was set and keeps `/health` not-ready regardless of
    // this `store(true)`.
    startup_ready.store(true, Ordering::Release);
    info!("Control plane startup complete; /health now reports ready");

    // Kubernetes CRD controller (Layer 8) — defaults to ON inside a K8s pod
    // (T2-B), opt-in via FERRUM_K8S_CONTROLLER_ENABLED outside one. When
    // enabled, watches Istio + Gateway API CRDs and reconciles them into
    // Ferrum config via translate_k8s_objects(). Runs alongside DB polling.
    let k8s_controller_handle = if env_config.k8s_controller_enabled {
        if env_config.k8s_node_locality_enabled && !env_config.k8s_pod_discovery_enabled {
            warn!(
                "FERRUM_K8S_NODE_LOCALITY_ENABLED=true has no effect because \
                 FERRUM_K8S_POD_DISCOVERY_ENABLED=false"
            );
        }
        if let Some(reason) = env_config.k8s_selectorless_external_endpoints_inactive_reason() {
            warn!(
                reason,
                "FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true has no effect: it needs \
                 the Node watch (FERRUM_K8S_POD_DISCOVERY_ENABLED=true and \
                 FERRUM_K8S_NODE_LOCALITY_ENABLED=true with nodes list/watch RBAC) to tell Node \
                 addresses and Node Pod CIDRs from external hosts, so EndpointSlice IPs no \
                 observed Pod claims stay refused"
            );
        }
        // T2-B: when `FERRUM_K8S_WATCH_NAMESPACES` isn't set, fall back to the
        // CP's namespace scope (T2-A). `CpScope::Single`/`Set` produce an
        // explicit watch list; `CpScope::All` returns `None` here, which the
        // controller already interprets as a cluster-wide watch (requires
        // ClusterRole). Operators with an explicit `FERRUM_K8S_WATCH_NAMESPACES`
        // value still win — the explicit override is preserved for the
        // hand-tuned case where the K8s watch scope intentionally differs
        // from the CP scope (e.g. shadow-watching a tenant namespace).
        let watch_namespaces = if !env_config.k8s_watch_namespaces.is_empty() {
            env_config.k8s_watch_namespaces.clone()
        } else {
            match cp_scope.explicit_namespaces() {
                Some(namespaces) => {
                    info!(
                        scope = cp_scope_for_log(&cp_scope),
                        namespaces = %sanitize_startup_scalar(namespaces.join(", ")),
                        "FERRUM_K8S_WATCH_NAMESPACES unset — deriving watch scope from CP scope"
                    );
                    namespaces
                }
                None => {
                    // CpScope::All — empty Vec signals cluster-wide watch.
                    info!(
                        "FERRUM_K8S_WATCH_NAMESPACES unset and CP scope=All — \
                         using cluster-wide K8s CRD watch (requires ClusterRole)"
                    );
                    Vec::new()
                }
            }
        };
        let controller_config = crate::k8s_controller::K8sControllerConfig {
            namespace: env_config.namespace.clone(),
            controller_namespace: env_config.k8s_controller_namespace.clone(),
            trust_domain: env_config.k8s_trust_domain.clone(),
            cluster_domain: env_config.k8s_cluster_domain.clone(),
            istio_root_namespace: env_config.k8s_istio_root_namespace.clone(),
            watch_namespaces,
            watch_istio: env_config.k8s_watch_istio_crds,
            watch_mesh_config: env_config.k8s_watch_mesh_config,
            watch_gateway_api: env_config.k8s_watch_gateway_api_crds,
            pod_discovery_enabled: env_config.k8s_pod_discovery_enabled,
            allow_selectorless_external_endpoints: env_config
                .k8s_selectorless_external_endpoints_active(),
            watch_node_locality: env_config.k8s_node_locality_enabled,
            gateway_api_data_plane_service_namespace: env_config
                .gateway_api_data_plane_service_namespace
                .clone(),
            gateway_api_data_plane_service_name: env_config
                .gateway_api_data_plane_service_name
                .clone(),
            gateway_api_status_address: env_config.gateway_api_status_address.clone(),
            // Effective Sidecar ingress materialization gate (F6 §6.2): ingress
            // is materialized only when enforcement is on AND not dry-run,
            // mirroring the slice builder's `sidecar_enforced && !sidecar_dry_run`
            // ingress predicate. The status writer reports `ingress_modeled` only
            // under this gate so it never over-reports in the default dry-run /
            // disabled posture.
            mesh_sidecar_ingress_enforced: env_config.mesh_sidecar_enforced
                && !env_config.mesh_sidecar_enforced_dry_run,
            debounce_ms: env_config.k8s_reconcile_debounce_ms,
            full_sync_interval_secs: env_config.k8s_full_sync_interval_secs,
            watch_idle_relist_secs: env_config.k8s_watch_idle_relist_secs,
            kubeconfig_path: env_config.k8s_kubeconfig_path.clone(),
            // Authoritative mesh config revision domain for this CP (#3611).
            // Distinct from `mesh_config_authority` above, which stays `None`
            // here: on a K8s-controller CP the mesh block is authored wholly by
            // the K8s overlay, so the change-log cursor stamps nothing.
            mesh_config_authority: resolve_k8s_mesh_config_authority(&env_config),
        };
        match crate::k8s_controller::start_k8s_controller(
            controller_config,
            config_arc.clone(),
            k8s_overlay_slot.clone(),
            broadcasts.clone(),
            cp_scope.clone(),
            dp_registry.clone(),
            mesh_update_tx.clone(),
            mesh_registry.clone(),
            publication_gate.clone(),
            shutdown_tx.subscribe(),
        )
        .await
        {
            Ok(handle) => {
                info!("Kubernetes CRD controller started");
                Some(handle)
            }
            Err(_error) => {
                error!("Failed to start K8s controller: Kubernetes client initialization failed");
                warn!(
                    "Continuing without K8s CRD watching — DB-sourced config still active. \
                     Check FERRUM_K8S_KUBECONFIG_PATH or in-cluster configuration."
                );
                None
            }
        }
    } else {
        if env_config.k8s_pod_discovery_enabled {
            warn!(
                "FERRUM_K8S_POD_DISCOVERY_ENABLED=true has no effect because \
                 FERRUM_K8S_CONTROLLER_ENABLED=false"
            );
        }
        if env_config.k8s_node_locality_enabled {
            warn!(
                "FERRUM_K8S_NODE_LOCALITY_ENABLED=true has no effect because \
                 FERRUM_K8S_CONTROLLER_ENABLED=false"
            );
        }
        if env_config.k8s_allow_selectorless_external_endpoints {
            warn!(
                "FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true has no effect because \
                 FERRUM_K8S_CONTROLLER_ENABLED=false"
            );
        }
        None
    };

    // Database polling loop -> push incremental deltas to DPs and mesh nodes (with shutdown).
    //
    // Uses the same incremental polling strategy as database mode: durable
    // change-log reads after the last accepted sequence cursor.
    // Deltas are broadcast as DELTA updates; DPs apply them via apply_incremental.
    // Falls back to FULL_SNAPSHOT on incremental poll failure.
    let poll_interval = Duration::from_secs(env_config.db_poll_interval);
    let poll_mesh_config_authority = mesh_config_authority.clone();
    let db_poll = db.clone();
    let config_poll = config_arc.clone();
    let overlay_poll = k8s_overlay_slot.clone();
    let publication_gate_poll = publication_gate.clone();
    let db_available_poll = db_available.clone();
    let config_rejected_poll = config_rejected.clone();
    let mut cp_poll_shutdown = shutdown_tx.subscribe();

    // DNS re-resolution for the database FQDN (same as database mode).
    // CP mode doesn't run a proxy, but still needs to detect DB IP changes.
    let db_hostname = db_backend::extract_db_hostname(&effective_url);
    let replica_hostname = effective_replica_url
        .as_deref()
        .and_then(db_backend::extract_db_hostname);
    let dns_cache_for_poll = DnsCache::new(DnsConfig {
        global_overrides: env_config.dns_overrides.clone(),
        resolver_addresses: env_config.dns_resolver_address.clone(),
        hosts_file_path: env_config.dns_resolver_hosts_file.clone(),
        dns_order: env_config.dns_order.clone(),
        ttl_override_seconds: env_config.dns_ttl_override,
        min_ttl_seconds: env_config.dns_min_ttl,
        stale_ttl_seconds: env_config.dns_stale_ttl,
        error_ttl_seconds: env_config.dns_error_ttl,
        max_cache_size: env_config.dns_cache_max_size,
        warmup_concurrency: env_config.dns_warmup_concurrency,
        slow_threshold_ms: env_config.dns_slow_threshold_ms,
        refresh_threshold_percent: env_config.dns_refresh_threshold_percent,
        failed_retry_interval_seconds: env_config.dns_failed_retry_interval,
        try_tcp_on_error: env_config.dns_try_tcp_on_error,
        num_concurrent_reqs: env_config.dns_num_concurrent_reqs,
        max_active_requests: env_config.dns_max_active_requests,
        max_concurrent_refreshes: env_config.dns_max_concurrent_refreshes,
        backend_allow_ips: env_config.backend_allow_ips.clone(),
        shard_amount: env_config.pool_shard_amount,
    });
    let db_url_for_reconnect = effective_url.clone();
    let replica_url_for_reconnect = effective_replica_url.clone();
    let poll_fallback_namespace = env_config.namespace.clone();
    let dp_registry_poll = dp_registry.clone();
    let poll_cert_expiry_warning_days = env_config.tls_cert_expiry_warning_days;
    let poll_slow_threshold_ms = env_config.db_slow_query_threshold_ms;
    let poll_backend_allow_ips = env_config.backend_allow_ips.clone();
    let rejected_delta_full_reload_threshold = env_config.db_rejected_delta_full_reload_threshold;
    let mesh_registry_poll = mesh_registry.clone();
    let poll_scope = cp_scope.clone();
    let poll_broadcasts = broadcasts.clone();
    let initial_polled_namespaces = polled_namespaces;
    let poll_auto_apply_plugin_migrations = env_config.auto_apply_plugin_migrations;

    // Poll freshness + bounded rejection metrics (CP registers the same type as
    // database mode so authenticated `/health` and `/metrics` can expose
    // `last_poll_completed_at` — issue #2986).
    // Share the live `db_available` flag so
    // `ferrum_database_config_source_connected` is the same atomic the admin
    // API reports, not a second copy that can drift (issue #4528).
    let database_delta_poll_metrics = Arc::new(
        crate::modes::database::DatabaseDeltaPollMetrics::with_config_source_flag(
            db_available.clone(),
        ),
    );
    crate::plugins::prometheus_metrics::global_registry()
        .set_database_delta_poll_metrics(database_delta_poll_metrics.clone());
    let database_delta_poll_metrics_for_poll = database_delta_poll_metrics.clone();

    let db_poll_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(poll_interval);
        // Match database mode: never burst catch-up full polls after a slow cycle.
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // skip first immediate tick
        let mut poll_pacer = AdminWritePollPacer::new();

        // Track the last known set of resolved IPs for the DB hostname.
        let mut last_db_ips: Option<Vec<IpAddr>> = None;
        let last_replica_ips: crate::modes::AdminReadReplicaDnsWatermark =
            Arc::new(tokio::sync::Mutex::new(None));
        let mut force_full_reload: Option<FullReloadReason> = None;
        let mut last_polled_namespaces = initial_polled_namespaces;
        let mut rejected_delta_tracker =
            CpRejectedDeltaTracker::new(rejected_delta_full_reload_threshold);
        // The poll task is the sole owner. Any pool topology swap resets this
        // gate; the first load from that pool must run the same custom-plugin
        // migration policy as startup before CP publishes or enables writes.
        let mut plugin_migrations_need_reconcile = false;

        let mut last_change_sequences = initial_change_sequences;

        loop {
            // Every pass through here follows a completed poll (or startup's
            // initial load): if it left the source available, that is the CP's
            // last successful source sync (issue #7639).
            config_source_freshness.observe();
            // A standalone MongoDB reads its collections one after another. A
            // poll that a write starts could overlap the next write and publish
            // a mix of old and new rows, so it keeps to the periodic tick, as
            // the change-stream watcher does. Asked before every wait, because
            // a reconnect or failover can change the topology. One that happens
            // inside a woken poll still loads at once: its timing no longer
            // follows the write, so it is no more likely to overlap another one
            // than a load at the tick, and the next tick reads everything again.
            let poll_wake = db_poll
                .config_reads_are_snapshots()
                .then_some(&admin_write_wake);
            tokio::select! {
                // Periodic tick, or the coalesced wake of a local admin write.
                // Both run the identical authoritative poll below.
                _ = poll_pacer.next_poll(&mut interval, poll_wake) => {
                    // Check if the database FQDN now resolves to different IPs
                    if let Some(ref hostname) = db_hostname
                        && let Ok(ips) = dns_cache_for_poll.resolve_all(hostname, None, None).await
                    {
                        let needs_reconnect = match &last_db_ips {
                            Some(prev) => {
                                let mut prev_sorted = prev.clone();
                                prev_sorted.sort();
                                let mut cur_sorted = ips.clone();
                                cur_sorted.sort();
                                prev_sorted != cur_sorted
                            }
                            None => false,
                        };
                        if needs_reconnect {
                            log_database_dns_change(
                                hostname,
                                last_db_ips.as_deref().unwrap_or(&[]),
                                &ips,
                            );
                            match db_poll.reconnect(&db_url_for_reconnect).await {
                                Ok(_) => {
                                    last_db_ips = Some(ips);
                                    force_full_reload =
                                        Some(FullReloadReason::DnsReconnect);
                                    plugin_migrations_need_reconcile = true;
                                    db_available_poll.store(false, Ordering::Relaxed);
                                }
                                Err(error) => {
                                    log_database_dns_reconnect_failure(hostname, &error);
                                }
                            }
                        } else {
                            last_db_ips = Some(ips);
                        }
                    }

                    if let Some(ref replica_url) = replica_url_for_reconnect {
                        crate::modes::schedule_admin_read_replica_reconnect_if_needed(
                            db_poll.clone(),
                            Some(replica_url.as_str()),
                            replica_hostname.as_deref(),
                            &dns_cache_for_poll,
                            last_replica_ips.clone(),
                            replica_reconnect_in_flight.clone(),
                        )
                        .await;
                    }

                    // Resolve the polled namespace list ONCE per tick, before
                    // the reload decision. For `Single`/`Set` this is the
                    // explicit list (no DB call). For `All`, authoritative
                    // namespace discovery runs once per tick — bounded cost vs.
                    // the per-resource queries that dominate poll time — and
                    // every full reload re-resolves so `CpScope::All` picks up
                    // newly created namespaces without dropping namespaces
                    // still present in the current snapshot if discovery
                    // temporarily shrinks.
                    let current_snapshot = config_poll.load_full();
                    let nslist = resolve_polled_namespaces(
                        db_poll.as_ref(),
                        &poll_scope,
                        &poll_fallback_namespace,
                        Some(current_snapshot.as_ref()),
                        Some(&last_polled_namespaces),
                    )
                    .await;

                    // Authoritative gateway trust drift check (issue #3727). A
                    // no-op on every backend whose trust document mutation and
                    // `config_changes` signal commit atomically (all SQL,
                    // replica-set MongoDB). On standalone MongoDB they are
                    // separate commits, so this poller can consume a signal,
                    // complete a full reload that still reads the old document,
                    // advance its cursor, and only then see the document commit
                    // with no later signal — and a revocation is the same race
                    // with the revoked roots left installed on every
                    // subscriber. Comparing the stored identity against the
                    // trust state the CURRENT published snapshot was built from
                    // detects both, per namespace, without depending on write
                    // ordering or on the writer surviving. It runs BEFORE the
                    // reload decision so the drifted generation is repaired
                    // through the one authoritative full-reload publication
                    // path in THIS tick rather than the next, and it is skipped
                    // when a full reload is already pending because that reload
                    // republishes trust anyway.
                    if force_full_reload.is_none() {
                        let trust_drifted = detect_gateway_trust_drift(
                            db_poll.as_ref(),
                            &nslist,
                            current_snapshot.as_ref(),
                        )
                        .await;
                        if !trust_drifted.is_empty() {
                            force_full_reload =
                                Some(FullReloadReason::GatewayTrustDrift);
                        }
                    }

                    if let Some(full_reload_reason) = force_full_reload {
                        match load_full_config_multi_with_sequence(
                            db_poll.as_ref(),
                            &nslist,
                            current_snapshot.as_ref(),
                            &last_change_sequences,
                            &poll_scope,
                            poll_mesh_config_authority.as_deref(),
                            published_mesh_sequence(&config_poll),
                            namespace_load_concurrency,
                        )
                        .await
                        {
                            Ok((outcome, sequences)) => {
                                if !reconcile_plugin_migrations_after_cp_reconnect(
                                    &db_poll,
                                    &db_available_poll,
                                    poll_auto_apply_plugin_migrations,
                                    &mut plugin_migrations_need_reconcile,
                                    full_reload_reason.migration_gate_context(),
                                )
                                .await
                                {
                                    database_delta_poll_metrics_for_poll.record_poll_completed();
                                    continue;
                                }
                                merge_refreshed_change_sequences(
                                    &mut last_change_sequences,
                                    sequences,
                                );
                                last_polled_namespaces = nslist.clone();
                                // A partial reload keeps the pending reason armed
                                // until every namespace holds an accepted snapshot
                                // and cursor from the active topology.
                                force_full_reload = if cp_full_reload_covers_all_namespaces(
                                    &outcome.rejected_namespaces,
                                    &outcome.failed_namespaces,
                                ) {
                                    None
                                } else {
                                    Some(full_reload_reason)
                                };
                                rejected_delta_tracker.record_accepted();
                                db_available_poll.store(true, Ordering::Relaxed);
                                publish_cp_full_reload(
                                    &publication_gate_poll,
                                    config_poll.as_ref(),
                                    &overlay_poll,
                                    outcome.config,
                                    &outcome.refreshed_namespaces,
                                    trust_publication_scope(
                                        &outcome.rejected_namespaces,
                                        &outcome.failed_namespaces,
                                    ),
                                    poll_broadcasts.as_ref(),
                                    &dp_registry_poll,
                                    &poll_scope,
                                    &mesh_update_tx,
                                    &mesh_registry_poll,
                                    poll_slow_threshold_ms,
                                );
                                settle_full_reload_rejection_state(
                                    &config_source_freshness,
                                    &db_poll,
                                    &db_available_poll,
                                    &config_rejected_poll,
                                    &outcome.rejected_namespaces,
                                    &outcome.failed_namespaces,
                                    full_reload_reason.reload_context(),
                                )
                                .await;
                                debug!(
                                    reason = full_reload_reason.as_label(),
                                    "Full config reload complete"
                                );
                            }
                            Err(e) => {
                                if crate::modes::is_poll_validation_rejection(&e.error) {
                                    record_full_reload_rejection_namespace_failures(&config_source_freshness, &e);
                                    if !reconcile_plugin_migrations_after_cp_reconnect(
                                        &db_poll,
                                        &db_available_poll,
                                        poll_auto_apply_plugin_migrations,
                                        &mut plugin_migrations_need_reconcile,
                                        full_reload_reason.rejected_load_context(),
                                    )
                                    .await
                                    {
                                        database_delta_poll_metrics_for_poll.record_poll_completed();
                                        continue;
                                    }
                                    // Reachable backend, invalid snapshot: keep the
                                    // admin API writable (subject to the migration
                                    // gate) for in-band repair and do NOT flip
                                    // reachability closed (issue #2158).
                                    crate::modes::record_config_validation_rejection(
                                        &db_poll,
                                        &db_available_poll,
                                        &config_rejected_poll,
                                        &e.error,
                                        full_reload_reason.reload_context(),
                                    )
                                    .await;
                                    database_delta_poll_metrics_for_poll.record_poll_failure(
                                        crate::modes::database::DatabasePollFailureReason::ValidationRejected,
                                    );
                                } else {
                                    error!(
                                        reason = full_reload_reason.as_label(),
                                        "Authoritative primary full config reload failed; attempting failover reconnect"
                                    );
                                    if matches!(
                                        attempt_cp_failover_full_reload(
                                            &config_source_freshness,
                                            &db_poll,
                                            &db_url_for_reconnect,
                                            &nslist,
                                            &config_poll,
                                            &poll_scope,
                                            poll_mesh_config_authority.as_deref(),
                                            &db_available_poll,
                                            &config_rejected_poll,
                                            poll_auto_apply_plugin_migrations,
                                            &mut plugin_migrations_need_reconcile,
                                            &mut force_full_reload,
                                            &mut last_polled_namespaces,
                                            &mut last_change_sequences,
                                            &mut rejected_delta_tracker,
                                            &publication_gate_poll,
                                            &overlay_poll,
                                            poll_broadcasts.as_ref(),
                                            &dp_registry_poll,
                                            &mesh_update_tx,
                                            &mesh_registry_poll,
                                            poll_slow_threshold_ms,
                                            namespace_load_concurrency,
                                            &database_delta_poll_metrics_for_poll,
                                            "Authoritative primary full config reload failed; keeping existing config and retrying",
                                        )
                                        .await,
                                        CpFailoverFullReloadOutcome::ConnectivityUnavailable
                                    ) {
                                        database_delta_poll_metrics_for_poll
                                            .record_config_source_unavailable(
                                                crate::modes::database::DatabasePollFailureReason::Connectivity,
                                            );
                                    }
                                }
                                database_delta_poll_metrics_for_poll.record_poll_completed();
                                continue;
                            }
                        }
                    } else {
                        // Incremental poll — only fetch changes since last poll
                        let load_started = std::time::Instant::now();
                        let incremental_load = load_incremental_config_multi(
                            db_poll.as_ref(),
                            &nslist,
                            &last_change_sequences,
                            namespace_load_concurrency,
                        )
                        .await;
                        let load_elapsed = load_started.elapsed();
                        match incremental_load
                        {
                            Ok(IncrementalMultiLoad {
                                result,
                                next_sequences,
                                load_failures,
                            }) => {
                                if !reconcile_plugin_migrations_after_cp_reconnect(
                                    &db_poll,
                                    &db_available_poll,
                                    poll_auto_apply_plugin_migrations,
                                    &mut plugin_migrations_need_reconcile,
                                    "incremental load after pool reconnect",
                                )
                                .await
                                {
                                    database_delta_poll_metrics_for_poll.record_poll_completed();
                                    continue;
                                }
                                db_available_poll.store(true, Ordering::Relaxed);
                                last_polled_namespaces = nslist.clone();
                                config_source_freshness.record_namespace_load_failures(
                                    load_failures.iter().map(|(namespace, _)| namespace.as_str()),
                                );

                                // Per-namespace delta-load failures are
                                // connectivity/decode faults, NOT validation
                                // rejections: they are already logged per
                                // namespace, their cursor is untouched so the
                                // next tick retries the same rows, and they must
                                // NOT be laundered through
                                // `record_config_validation_rejection` — that
                                // path asserts the backend proved itself
                                // reachable for this read and would re-derive
                                // `db_available` from a deferred-migration probe
                                // on every poll tick.
                                if !load_failures.is_empty() {
                                    warn!(
                                        failed_namespaces = %sanitize_startup_scalar(load_failures
                                            .iter()
                                            .map(|(ns, _)| ns.as_str())
                                            .collect::<Vec<_>>()
                                            .join(",")),
                                        "CP incremental poll skipped namespace(s) after a load \
                                         failure; their cursors are unchanged and the remaining \
                                         namespaces continue"
                                    );
                                }

                                if result.is_empty() {
                                    // Advance cursors only for namespaces that
                                    // loaded successfully (possibly empty).
                                    merge_refreshed_change_sequences(
                                        &mut last_change_sequences,
                                        next_sequences,
                                    );
                                    rejected_delta_tracker.record_accepted();
                                    // An empty incremental does not re-validate
                                    // the whole snapshot (#2158). If a standing
                                    // rejection remains, schedule an
                                    // authoritative full reload so the flag can
                                    // clear once the full snapshot is clean —
                                    // otherwise a self-healed tenant would leave
                                    // `config_rejected` stuck with the tracker
                                    // reset and no escalation path.
                                    if config_rejected_poll.load(Ordering::Relaxed) {
                                        force_full_reload = Some(FullReloadReason::StandingRejection);
                                    }
                                    database_delta_poll_metrics_for_poll.record_poll_completed();
                                    continue;
                                }
                                let poll_ts = result.poll_timestamp;
                                let version = poll_ts.to_rfc3339();

                                // Partition-first: validate and publish each
                                // namespace independently so one bad tenant
                                // cannot freeze the others (#2983). CAS so a
                                // concurrent reconciler overlay is not lost
                                // (#2984).
                                // Removals carry NamespacedResourceId end-to-end
                                // (main's incremental-apply namespace keys), so
                                // partition needs no pre-delete id→ns lookup.
                                let mut partitions =
                                    partition_incremental_by_namespace(result.clone());
                                // The combined result carries the maximum cursor
                                // across every successfully loaded namespace.
                                // Restore each partition's own durable cursor so
                                // a rejected tenant cannot advance the revision
                                // of accepted content (#2473).
                                for (namespace, partition) in &mut partitions {
                                    if let Some(sequence) = next_sequences.get(namespace) {
                                        partition.sequence_cursor = *sequence;
                                    }
                                }

                                // `result` is non-empty and every change is
                                // bucketed by its own namespace (removals carry
                                // a NamespacedResourceId), so `partitions` is
                                // non-empty here.
                                // Commit + DP/mesh emission are one publication
                                // section, so a concurrent K8s reconcile full
                                // snapshot can never be emitted after these
                                // deltas and erase them in subscribers.
                                let changed_resources =
                                    crate::modes::database::incremental_resource_count(&result);
                                let publish_started = std::time::Instant::now();
                                let compose = publish_cp_incremental(
                                    &publication_gate_poll,
                                    config_poll.as_ref(),
                                    &partitions,
                                    &version,
                                    result.sequence_cursor,
                                    poll_ts,
                                    poll_broadcasts.as_ref(),
                                    &dp_registry_poll,
                                    &poll_scope,
                                    &mesh_update_tx,
                                    &mesh_registry_poll,
                                    &last_change_sequences,
                                );
                                crate::modes::database::log_config_change_applied(
                                    crate::modes::database::ConfigChangeStages {
                                        path: "incremental",
                                        trigger: "control plane",
                                        resources: changed_resources,
                                        sequence: Some(result.sequence_cursor),
                                        load: load_elapsed,
                                        apply: publish_started.elapsed(),
                                        write_to_live: None,
                                    },
                                    poll_slow_threshold_ms,
                                );

                                // These deltas are live, so their cursors move now. A
                                // failed escalation reload below leaves this tick
                                // early, and with an old cursor the next poll would
                                // publish the same rows again at a higher mesh revision.
                                advance_published_change_sequences(
                                    &mut last_change_sequences,
                                    &next_sequences,
                                    &partitions,
                                    &compose.accepted,
                                );

                                // Warn-only validators (same set as
                                // `ProxyState::validate_full_config`) run on the
                                // composed view rather than on a second scratch
                                // clone, so they describe exactly what was
                                // published and the healthy path still pays for
                                // only one `GatewayConfig` clone per tick.
                                if let Err(errors) = compose
                                    .config
                                    .validate_all_fields_with_ip_policy(
                                        poll_cert_expiry_warning_days,
                                        &poll_backend_allow_ips,
                                    )
                                {
                                    for msg in &errors {
                                        warn!(
                                            "CP config field validation: {}",
                                            sanitize_startup_cause(msg, &[])
                                        );
                                    }
                                }
                                if let Err(errors) = compose.config.validate_hosts() {
                                    for msg in &errors {
                                        warn!(
                                            "CP config validation: {}",
                                            sanitize_startup_cause(msg, &[])
                                        );
                                    }
                                }

                                if !compose.rejected.is_empty() {
                                    let rejection_pairs: Vec<(String, String)> = compose
                                        .rejected
                                        .iter()
                                        .map(|(ns, errors)| (ns.clone(), errors.join("; ")))
                                        .collect();
                                    // Identify the stuck batch by the REJECTED
                                    // namespaces' cursors only. Keying on every
                                    // namespace would reset the counter on every
                                    // tick a healthy tenant advanced, so a
                                    // persistently invalid tenant would never
                                    // reach the escalation threshold and
                                    // `config_rejected` could never be cleared
                                    // by an accepted full reload.
                                    let rejected_sequences: HashMap<String, u64> = compose
                                        .rejected
                                        .iter()
                                        .filter_map(|(ns, _)| {
                                            next_sequences.get(ns).map(|seq| (ns.clone(), *seq))
                                        })
                                        .collect();
                                    let decision = rejected_delta_tracker
                                        .record_rejection(&rejected_sequences);
                                    // Only probe the deferred-migration gate on
                                    // the transition into the rejected state or
                                    // on an escalation tick, so a long-lived bad
                                    // tenant does not add a DB round trip to
                                    // every poll cycle.
                                    if (decision.should_escalate
                                        || !config_rejected_poll.load(Ordering::Relaxed))
                                        && let Some(rejection) =
                                            namespace_rejection_error(&rejection_pairs)
                                    {
                                        crate::modes::record_config_validation_rejection(
                                            &db_poll,
                                            &db_available_poll,
                                            &config_rejected_poll,
                                            &rejection,
                                            "incremental validation",
                                        )
                                        .await;
                                        database_delta_poll_metrics_for_poll.record_poll_failure(
                                            crate::modes::database::DatabasePollFailureReason::ValidationRejected,
                                        );
                                    }
                                    if decision.should_escalate {
                                        error!(
                                            consecutive_identical_rejections = decision.consecutive,
                                            "Repeated CP delta rejection reached threshold; attempting authoritative full reload"
                                        );
                                        match load_full_config_multi_with_sequence(
                                            db_poll.as_ref(),
                                            &nslist,
                                            config_poll.load_full().as_ref(),
                                            &last_change_sequences,
                                            &poll_scope,
                                            poll_mesh_config_authority.as_deref(),
                                            published_mesh_sequence(&config_poll),
                                            namespace_load_concurrency,
                                        )
                                        .await
                                        {
                                            Ok((outcome, sequences)) => {
                                                merge_refreshed_change_sequences(
                                                    &mut last_change_sequences,
                                                    sequences,
                                                );
                                                last_polled_namespaces = nslist.clone();
                                                publish_cp_full_reload(
                                                    &publication_gate_poll,
                                                    config_poll.as_ref(),
                                                    &overlay_poll,
                                                    outcome.config,
                                                    &outcome.refreshed_namespaces,
                                                    trust_publication_scope(
                                                        &outcome.rejected_namespaces,
                                                        &outcome.failed_namespaces,
                                                    ),
                                                    poll_broadcasts.as_ref(),
                                                    &dp_registry_poll,
                                                    &poll_scope,
                                                    &mesh_update_tx,
                                                    &mesh_registry_poll,
                                                    poll_slow_threshold_ms,
                                                );
                                                rejected_delta_tracker.record_accepted();
                                                db_available_poll.store(true, Ordering::Relaxed);
                                                settle_full_reload_rejection_state(
                                                    &config_source_freshness,
                                                    &db_poll,
                                                    &db_available_poll,
                                                    &config_rejected_poll,
                                                    &outcome.rejected_namespaces,
                                                    &outcome.failed_namespaces,
                                                    "rejected-delta escalation full reload",
                                                )
                                                .await;
                                                info!(
                                                    "Rejected CP delta recovered by authoritative full reload and full-snapshot broadcast"
                                                );
                                            }
                                            Err(error) => {
                                                if crate::modes::is_poll_validation_rejection(
                                                    &error.error,
                                                ) {
                                                    record_full_reload_rejection_namespace_failures(
                                                        &config_source_freshness,
                                                        &error,
                                                    );
                                                    crate::modes::record_config_validation_rejection(
                                                        &db_poll,
                                                        &db_available_poll,
                                                        &config_rejected_poll,
                                                        &error.error,
                                                        "rejected-delta escalation full reload",
                                                    )
                                                    .await;
                                                    database_delta_poll_metrics_for_poll.record_poll_failure(
                                                        crate::modes::database::DatabasePollFailureReason::ValidationRejected,
                                                    );
                                                } else {
                                                    warn!(
                                                        "Authoritative full reload failed after repeated CP delta rejection; attempting failover reconnect"
                                                    );
                                                    if matches!(
                                                        attempt_cp_failover_full_reload(
                                                            &config_source_freshness,
                                                            &db_poll,
                                                            &db_url_for_reconnect,
                                                            &nslist,
                                                            &config_poll,
                                                            &poll_scope,
                                                            poll_mesh_config_authority.as_deref(),
                                                            &db_available_poll,
                                                            &config_rejected_poll,
                                                            poll_auto_apply_plugin_migrations,
                                                            &mut plugin_migrations_need_reconcile,
                                                            &mut force_full_reload,
                                                            &mut last_polled_namespaces,
                                                            &mut last_change_sequences,
                                                            &mut rejected_delta_tracker,
                                                            &publication_gate_poll,
                                                            &overlay_poll,
                                                            poll_broadcasts.as_ref(),
                                                            &dp_registry_poll,
                                                            &mesh_update_tx,
                                                            &mesh_registry_poll,
                                                            poll_slow_threshold_ms,
                                                            namespace_load_concurrency,
                                                            &database_delta_poll_metrics_for_poll,
                                                            "Authoritative full reload failed after repeated CP delta rejection; keeping the last accepted cursors and cached config",
                                                        )
                                                        .await,
                                                        CpFailoverFullReloadOutcome::ConnectivityUnavailable
                                                    ) {
                                                        database_delta_poll_metrics_for_poll
                                                            .record_config_source_unavailable(
                                                                crate::modes::database::DatabasePollFailureReason::Connectivity,
                                                            );
                                                    }
                                                }
                                            }
                                        }
                                        database_delta_poll_metrics_for_poll
                                            .record_poll_completed();
                                        continue;
                                    }
                                    if compose.accepted.is_empty() {
                                        warn!(
                                            consecutive_identical_rejections = decision.consecutive,
                                            "Incremental CP config update rejected by validation; leaving sequence cursors unchanged so the next poll retries the same rows"
                                        );
                                        database_delta_poll_metrics_for_poll
                                            .record_poll_completed();
                                        continue;
                                    }
                                }

                                info!(
                                    "Incremental config update validated and pushed to {} namespace(s) (version={})",
                                    compose.accepted.len(),
                                    sanitize_startup_scalar(&version)
                                );
                                if compose.rejected.is_empty() {
                                    rejected_delta_tracker.record_accepted();
                                    // Per-tenant isolation can accept every
                                    // changed partition via incremental after a
                                    // prior rejection. That must not clear
                                    // `config_rejected` by itself (#2158: only a
                                    // full reload re-validates the whole
                                    // snapshot), but it also resets the
                                    // rejection tracker — so without a forced
                                    // full reload the standing signal would
                                    // never clear.
                                    if config_rejected_poll.load(Ordering::Relaxed) {
                                        force_full_reload = Some(FullReloadReason::StandingRejection);
                                    }
                                }
                            }
                            Err(e) => {
                                if db_backend::is_incremental_full_reload_required(&e) {
                                    info!(
                                        "Consumer change detected; using authoritative full reload for credential rehydration"
                                    );
                                } else if db_backend::is_standalone_mongo_incremental_refusal(&e) {
                                    // Designed standalone path, not a failure (#7682).
                                    if db_backend::first_standalone_mongo_full_reload() {
                                        info!(
                                            "Standalone MongoDB: incremental polling is unavailable, so every config poll is a full reload"
                                        );
                                    } else {
                                        debug!("Standalone MongoDB config poll: full reload");
                                    }
                                } else {
                                    warn!(
                                        reason = db_backend::incremental_fallback_reason(&e),
                                        "Authoritative primary incremental poll failed, falling back to full reload"
                                    );
                                }
                                // Fallback to full config load + full snapshot broadcast
                                match load_full_config_multi_with_sequence(
                                    db_poll.as_ref(),
                                    &nslist,
                                    current_snapshot.as_ref(),
                                    &last_change_sequences,
                                    &poll_scope,
                                    poll_mesh_config_authority.as_deref(),
                                    published_mesh_sequence(&config_poll),
                                    namespace_load_concurrency,
                                )
                                .await
                                {
                                    Ok((outcome, sequences)) => {
                                        if !reconcile_plugin_migrations_after_cp_reconnect(
                                            &db_poll,
                                            &db_available_poll,
                                            poll_auto_apply_plugin_migrations,
                                            &mut plugin_migrations_need_reconcile,
                                            "full fallback load after pool reconnect",
                                        )
                                        .await
                                        {
                                            database_delta_poll_metrics_for_poll.record_poll_completed();
                                            continue;
                                        }
                                        db_available_poll.store(true, Ordering::Relaxed);
                                        last_polled_namespaces = nslist.clone();
                                        merge_refreshed_change_sequences(
                                            &mut last_change_sequences,
                                            sequences,
                                        );
                                        rejected_delta_tracker.record_accepted();
                                        publish_cp_full_reload(
                                            &publication_gate_poll,
                                            config_poll.as_ref(),
                                            &overlay_poll,
                                            outcome.config,
                                            &outcome.refreshed_namespaces,
                                            trust_publication_scope(
                                                &outcome.rejected_namespaces,
                                                &outcome.failed_namespaces,
                                            ),
                                            poll_broadcasts.as_ref(),
                                            &dp_registry_poll,
                                            &poll_scope,
                                            &mesh_update_tx,
                                            &mesh_registry_poll,
                                            poll_slow_threshold_ms,
                                        );
                                        settle_full_reload_rejection_state(
                                            &config_source_freshness,
                                            &db_poll,
                                            &db_available_poll,
                                            &config_rejected_poll,
                                            &outcome.rejected_namespaces,
                                            &outcome.failed_namespaces,
                                            "full fallback reload",
                                        )
                                        .await;
                                        info!("Configuration reloaded from database (full fallback) and pushed to DPs and mesh nodes");
                                    }
                                    Err(e2) => {
                                        // Classify the primary full-reload error before
                                        // failover: a validation rejection is identical
                                        // on every replica, so keep the last known-good
                                        // config + admin writable and skip failover
                                        // (issue #2158).
                                        if crate::modes::is_poll_validation_rejection(&e2.error) {
                                            record_full_reload_rejection_namespace_failures(&config_source_freshness, &e2);
                                            if !reconcile_plugin_migrations_after_cp_reconnect(
                                                &db_poll,
                                                &db_available_poll,
                                                poll_auto_apply_plugin_migrations,
                                                &mut plugin_migrations_need_reconcile,
                                                "validation-rejected full fallback load after pool reconnect",
                                            )
                                            .await
                                            {
                                                database_delta_poll_metrics_for_poll.record_poll_completed();
                                                continue;
                                            }
                                            crate::modes::record_config_validation_rejection(
                                                &db_poll,
                                                &db_available_poll,
                                                &config_rejected_poll,
                                                &e2.error,
                                                "full fallback reload",
                                            )
                                            .await;
                                            database_delta_poll_metrics_for_poll.record_poll_failure(
                                                crate::modes::database::DatabasePollFailureReason::ValidationRejected,
                                            );
                                            database_delta_poll_metrics_for_poll.record_poll_completed();
                                            continue;
                                        }
                                        // Both incremental and full reload failed —
                                        // try failover URLs before giving up.
                                        if matches!(
                                            attempt_cp_failover_full_reload(
                                                &config_source_freshness,
                                                &db_poll,
                                                &db_url_for_reconnect,
                                                &nslist,
                                                &config_poll,
                                                &poll_scope,
                                                poll_mesh_config_authority.as_deref(),
                                                &db_available_poll,
                                                &config_rejected_poll,
                                                poll_auto_apply_plugin_migrations,
                                                &mut plugin_migrations_need_reconcile,
                                                &mut force_full_reload,
                                                &mut last_polled_namespaces,
                                                &mut last_change_sequences,
                                                &mut rejected_delta_tracker,
                                                &publication_gate_poll,
                                                &overlay_poll,
                                                poll_broadcasts.as_ref(),
                                                &dp_registry_poll,
                                                &mesh_update_tx,
                                                &mesh_registry_poll,
                                                poll_slow_threshold_ms,
                                                namespace_load_concurrency,
                                                &database_delta_poll_metrics_for_poll,
                                                "Authoritative primary full config reload also failed (serving cached)",
                                            )
                                            .await,
                                            CpFailoverFullReloadOutcome::ConnectivityUnavailable
                                        ) {
                                            database_delta_poll_metrics_for_poll
                                                .record_config_source_unavailable(
                                                    crate::modes::database::DatabasePollFailureReason::Connectivity,
                                                );
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Normal fallthrough: success, empty, rejection, or handled error.
                    database_delta_poll_metrics_for_poll.record_poll_completed();
                }
                _ = cp_poll_shutdown.changed() => {
                    info!("CP database polling shutting down");
                    return;
                }
            }
        }
    });

    let db_poll_supervisor = {
        let startup_ready = startup_ready.clone();
        let serving_degraded = serving_degraded.clone();
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            crate::modes::db_poll_supervision::supervise_control_plane_poll_task(
                db_poll_handle,
                startup_ready,
                serving_degraded,
                shutdown_rx,
            )
            .await;
        })
    };

    let mesh_registry_reaper_handle = {
        let registry = mesh_registry.clone();
        let drift = mesh_slice_drift.clone();
        let mut shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(MESH_NODE_REGISTRY_REAPER_INTERVAL);
            interval.tick().await;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = crate::time_compat::UtcTimestamp::now();
                        let removed = registry.remove_stale_heartbeats(
                            now,
                            mesh_node_registry_stale_ttl(),
                        );
                        if removed > 0 {
                            warn!(
                                removed,
                                "Removed stale mesh nodes after heartbeat timeout"
                            );
                        }
                        let drift_removed = drift.reap_expired(
                            now,
                            ::time::SignedDuration::seconds(
                                crate::grpc::mesh_slice_drift::MESH_SLICE_DRIFT_RETENTION_SECONDS,
                            ),
                        );
                        if drift_removed > 0 {
                            // Routine retention expiry of an observability row,
                            // not an operator-actionable condition.
                            info!(
                                removed = drift_removed,
                                "Removed expired mesh slice-drift rows after retention timeout"
                            );
                        }
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                }
            }
        })
    };
    let runtime_system_handle = crate::system_metrics::start_sampler(
        None,
        env_config.runtime_metrics_system_sample_interval_ms,
        shutdown_tx.subscribe(),
    );
    let runtime_window_handle = crate::runtime_metrics::start_window_rotator(
        env_config.runtime_metrics_window_1m_seconds,
        env_config.runtime_metrics_window_5m_seconds,
        shutdown_tx.subscribe(),
    );

    // Wait for ALL listener handles to exit, or the shutdown signal if no
    // listeners were spawned (e.g., admin_http=0, no admin TLS, gRPC port=0).
    //
    // CP listener supervision keeps a single drain budget per wake reason
    // (listener exit vs operator SIGINT/SIGTERM) so a monitor-originated
    // shutdown cannot be overwritten by an outer equal-timeout `Ok(())`:
    //
    // 1. On the shutdown signal, every listener observes it via its own
    //    `shutdown_tx.subscribe()` receiver and exits gracefully —
    //    `serve_with_incoming_shutdown` for gRPC (so tonic completes
    //    in-flight RPCs and `TrackedStream`'s `Drop` deregisters the DP
    //    from `DpNodeRegistry`), and the watch-driven shutdown loops for
    //    admin HTTP/HTTPS. Expected Ok exits after SIGINT/SIGTERM stay clean;
    //    a stuck sibling after operator stop still returns Ok after the
    //    configured drain timeout.
    // 2. If a listener returns a serve error, panics, or exits Ok without a
    //    prior shutdown request, the monitor preserves that first unexpected
    //    failure, fires shutdown so siblings drain under the same timeout
    //    bound, and propagates Err from `run()` so the process exits non-zero
    //    even when a sibling is still stuck at the deadline.
    let mut listener_handles: Vec<(String, ListenerJoinHandle)> = Vec::new();
    if let Some(handle) = admin_http_handle {
        listener_handles.push(("CP admin HTTP listener".to_string(), handle));
    }
    if let Some(handle) = grpc_handle {
        listener_handles.push(("CP gRPC server".to_string(), handle));
    }
    if let Some(handle) = admin_https_handle {
        listener_handles.push(("CP admin HTTPS listener".to_string(), handle));
    }

    let listener_result = wait_for_cp_listeners_until_shutdown_or_exit(
        listener_handles,
        shutdown_tx.clone(),
        Duration::from_secs(5),
    )
    .await;

    // Kubernetes controller teardown (#3220). The handle owns every CRD
    // watcher, the reconciler, the CRD reprobe task, and every replacement
    // watcher that reprobe registered later; dropping those `JoinHandle`s
    // would *detach* the tasks, so CP mode would return without any
    // happens-before boundary proving watchers, status writers, and reconciler
    // broadcasts had stopped. `shutdown()` signals the watch channel, closes
    // the registry against further dynamic registration, then awaits every
    // task under one bounded grace budget, aborting whatever is still running
    // at the deadline and confirming those aborts in a bounded settle phase.
    //
    // Note the global shutdown watch is already `true` by the time we get here
    // (`wait_for_cp_listeners_until_shutdown_or_exit` observed or fired it), so
    // "did this task exit early?" cannot be decided here at all: each task
    // recorded the watch's value inside itself, at the point its own future
    // returned.
    //
    // Ordering: after the listeners, so no DP stream is still consuming
    // reconciler broadcasts while the controller winds down, and before the
    // remaining background handles.
    let k8s_controller_result = match k8s_controller_handle {
        Some(handle) => {
            let outcome = handle
                .shutdown(&shutdown_tx, K8S_CONTROLLER_SHUTDOWN_GRACE)
                .await;
            if outcome.is_clean() {
                info!(
                    tasks = outcome.completed.len(),
                    "Kubernetes CRD controller stopped cleanly"
                );
            } else {
                warn!(
                    completed = outcome.completed.len(),
                    exited_before_shutdown = outcome.exited_before_shutdown.len(),
                    failed = outcome.failed.len(),
                    timed_out = outcome.timed_out.len(),
                    abort_unconfirmed = outcome.abort_unconfirmed.len(),
                    "Kubernetes CRD controller shutdown was not clean"
                );
            }
            outcome.failure_error()
        }
        None => None,
    };

    // Wait for background tasks to drain cleanly, with a timeout to prevent
    // hanging if a task is stuck (e.g., blocked on a DB query). Same 5 s
    // cap as the pre-refactor inline timeout — a stuck DB poll is never
    // allowed to wedge graceful shutdown.
    let mut background_handles = vec![
        db_poll_supervisor,
        mesh_registry_reaper_handle,
        runtime_system_handle,
        runtime_window_handle,
    ];
    if let Some(handle) = db_tls_reload_handle {
        background_handles.push(handle);
    }
    if let Some(handle) = audit_retention_sweep_handle {
        background_handles.push(handle);
    }
    if let Some(handle) = trust_bundle_reload_handle {
        background_handles.push(handle);
    }
    crate::modes::file::join_background_handles(background_handles, Duration::from_secs(5)).await;

    // Drain accepted audit events while the database Arc is still alive (issue
    // #2421). Bounded by the graceful-shutdown drain budget: anything still
    // undelivered when the deadline expires stays in the durable spool and is
    // replayed by the next process. Explicit memory-only mode instead accounts
    // any deadline loss and latches degraded health.
    crate::admin::audit::shutdown(Duration::from_secs(
        env_config.shutdown_drain_seconds.clamp(5, 60),
    ))
    .await;

    // A listener failure is the more direct operational signal, so it wins the
    // exit code; a controller-task panic or early exit is surfaced only when
    // the listeners themselves shut down cleanly (it is logged either way).
    match (listener_result, k8s_controller_result) {
        (Err(err), _) => Err(err),
        (Ok(()), Some(err)) => Err(err),
        (Ok(()), None) => Ok(()),
    }
}

pub(crate) async fn wait_for_cp_listeners_until_shutdown_or_exit(
    listener_handles: Vec<(String, ListenerJoinHandle)>,
    shutdown_tx: crate::overload::ShutdownSender,
    drain_timeout: Duration,
) -> Result<(), anyhow::Error> {
    if listener_handles.is_empty() {
        wait_for_cp_shutdown(&shutdown_tx).await;
        info!("Shutdown signal received with no active listeners");
        return Ok(());
    }

    // Run supervision inline (no outer select + equal drain timeout). An earlier
    // shape raced a monitor-originated shutdown against an outer `drain_timeout`
    // that could abort the monitor and convert a preserved listener failure into
    // `Ok(())`. Provenance lives inside the monitor: listener-exit vs operator
    // shutdown each own a single drain budget and return their own result.
    monitor_cp_listener_handles_until_exit(listener_handles, shutdown_tx, drain_timeout).await
}

/// Wake reason for the first event observed while supervising CP listeners.
enum CpListenerMonitorWake {
    /// A listener task completed (Ok, Err, or panic/join failure).
    ListenerExit(
        String,
        Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
    ),
    /// Shared shutdown watch flipped before any listener exited (SIGINT/SIGTERM).
    OperatorShutdown,
}

async fn monitor_cp_listener_handles_until_exit(
    listener_handles: Vec<(String, ListenerJoinHandle)>,
    shutdown_tx: crate::overload::ShutdownSender,
    drain_timeout: Duration,
) -> Result<(), anyhow::Error> {
    use futures_util::stream::{FuturesUnordered, StreamExt};

    // Dropping a JoinHandle detaches its task. Retain independent abort handles
    // so a listener that ignores shutdown cannot outlive the bounded drain.
    let abort_handles: Vec<tokio::task::AbortHandle> = listener_handles
        .iter()
        .map(|(_, handle)| handle.abort_handle())
        .collect();
    let mut futures: FuturesUnordered<_> = listener_handles
        .into_iter()
        .map(|(name, handle)| async move { (name, handle.await) })
        .collect();

    // Operator already requested stop before supervision began (e.g. SIGTERM
    // landed while listeners were still being spawned into the wait helper).
    if *shutdown_tx.borrow() {
        return drain_cp_listener_futures(
            &mut futures,
            &abort_handles,
            drain_timeout,
            "Timed out waiting for CP listeners to drain after shutdown",
        )
        .await;
    }

    let wake = tokio::select! {
        // Prefer a completed listener over a concurrent operator shutdown so an
        // unsolicited/error/panic exit is classified before the drain path can
        // treat a pre-shutdown Ok as an expected clean stop.
        biased;
        Some((name, join)) = futures.next() => {
            CpListenerMonitorWake::ListenerExit(name, join)
        }
        _ = wait_for_cp_shutdown(&shutdown_tx) => {
            CpListenerMonitorWake::OperatorShutdown
        }
    };

    match wake {
        CpListenerMonitorWake::OperatorShutdown => {
            // Explicit SIGINT/SIGTERM: one drain budget for every still-running
            // listener. Stuck siblings stay Ok; serve errors / panics still
            // surface because the drain loop preserves the first failure even
            // when the deadline expires afterward.
            drain_cp_listener_futures(
                &mut futures,
                &abort_handles,
                drain_timeout,
                "Timed out waiting for CP listeners to drain after shutdown",
            )
            .await
        }
        CpListenerMonitorWake::ListenerExit(first_name, first_join) => {
            let shutdown_already_requested = *shutdown_tx.borrow();
            let first_error =
                classify_cp_listener_exit(&first_name, first_join, shutdown_already_requested);

            info!(
                listener = %first_name,
                "CP listener task exited; triggering control-plane shutdown"
            );
            shutdown_tx.shutdown();

            let remaining_result = drain_cp_listener_futures(
                &mut futures,
                &abort_handles,
                drain_timeout,
                "Timed out waiting for remaining CP listeners to drain after listener exit",
            )
            .await;

            match (first_error, remaining_result) {
                (Some(err), _) => Err(err),
                (None, Err(err)) => Err(err),
                (None, Ok(())) => Ok(()),
            }
        }
    }
}

/// Drain remaining CP listener join futures under a single deadline.
///
/// Failures observed before the deadline are preserved and returned even if a
/// sibling is still stuck when the timeout fires. On timeout, all retained
/// abort handles are fired (completed tasks are unaffected), then remaining
/// join futures are dropped. A prior clean operator stop stays `Ok` when no
/// failure was collected.
async fn drain_cp_listener_futures<Fut>(
    futures: &mut futures_util::stream::FuturesUnordered<Fut>,
    abort_handles: &[tokio::task::AbortHandle],
    drain_timeout: Duration,
    timeout_message: &str,
) -> Result<(), anyhow::Error>
where
    Fut: std::future::Future<
            Output = (
                String,
                Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
            ),
        >,
{
    use futures_util::stream::StreamExt;

    if futures.is_empty() {
        return Ok(());
    }

    let mut first_error: Option<anyhow::Error> = None;
    let deadline = tokio::time::Instant::now() + drain_timeout;

    loop {
        if futures.is_empty() {
            break;
        }
        match tokio::time::timeout_at(deadline, futures.next()).await {
            Ok(Some((name, join))) => {
                // Shutdown has been requested by this point (operator or a prior
                // listener exit), so Ok exits are expected. Errors/panics still
                // classify as failures.
                if let Some(err) = classify_cp_listener_exit(&name, join, true)
                    && first_error.is_none()
                {
                    first_error = Some(err);
                }
            }
            Ok(None) => break,
            Err(_) => {
                warn!("{timeout_message}");
                for abort_handle in abort_handles {
                    abort_handle.abort();
                }
                // Once abort has been requested, release the remaining join
                // futures without detaching still-running listeners.
                *futures = futures_util::stream::FuturesUnordered::new();
                break;
            }
        }
    }

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn classify_cp_listener_exit(
    name: &str,
    join: Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
    shutdown_already_requested: bool,
) -> Option<anyhow::Error> {
    match join {
        Ok(Ok(())) if shutdown_already_requested => None,
        Ok(Ok(())) => Some(anyhow::anyhow!(
            "{name} exited unexpectedly without a shutdown request"
        )),
        Ok(Err(err)) => {
            error!(
                "CP listener task `{}` failed: {}",
                name,
                crate::modes::file::listener_failure_for_log(&err)
            );
            Some(err.context(format!("{name} failed")))
        }
        #[cfg(panic = "unwind")]
        Err(err) if err.is_panic() => {
            error!("CP listener task `{}` panicked", name);
            Some(anyhow::anyhow!("{name} panicked: {err}"))
        }
        Err(err) => {
            error!("CP listener task `{}` failed to join", name);
            Some(anyhow::anyhow!("{name} failed to join: {err}"))
        }
    }
}

async fn wait_for_cp_shutdown(shutdown_tx: &crate::overload::ShutdownSender) {
    let mut wait_shutdown = shutdown_tx.subscribe();
    while !*wait_shutdown.borrow() {
        if wait_shutdown.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::db_backend::{IncrementalResult, NamespacedResourceId};
    use crate::config::types::*;
    use crate::time_compat::UtcTimestamp;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Instant;

    thread_local! {
        /// Snapshot-wide namespace collections made on this thread.
        pub(super) static RETAINED_NAMESPACE_SCANS: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    /// Issue #8272: an explicit scope never reads the snapshot; `All` reads it
    /// to keep polling a namespace that discovery no longer reports.
    #[test]
    fn only_wildcard_scope_collects_snapshot_namespaces() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let store = DatabaseStore::connect_offline_with_pool_config(
                "sqlite",
                "sqlite::memory:",
                &[],
                DbPoolConfig::default(),
            )
            .await
            .unwrap();
            // Discovery fails at once: no live database.
            store.pool().close().await;
            let mut consumer = make_consumer("c1");
            consumer.namespace = " tenant-z ".to_string();
            let snapshot = GatewayConfig {
                proxies: vec![make_proxy("p1"), make_proxy("p2")],
                consumers: vec![consumer],
                ..Default::default()
            };
            let set = CpScope::Set(["b", "a"].map(String::from).into_iter().collect());

            RETAINED_NAMESPACE_SCANS.set(0);
            for (scope, expected) in [
                (CpScope::Single("a".to_string()), vec!["a"]),
                (set, vec!["a", "b"]),
            ] {
                let polled =
                    resolve_polled_namespaces(&store, &scope, "ferrum", Some(&snapshot), None)
                        .await;
                assert_eq!(polled, expected);
            }
            assert_eq!(RETAINED_NAMESPACE_SCANS.get(), 0);

            // Failed discovery keeps the previous list when there is one.
            let previous = vec!["previous".to_string()];
            let polled = resolve_polled_namespaces(
                &store,
                &CpScope::All,
                "ferrum",
                Some(&snapshot),
                Some(&previous),
            )
            .await;
            assert_eq!(polled, previous);
            assert_eq!(RETAINED_NAMESPACE_SCANS.get(), 0);

            let polled =
                resolve_polled_namespaces(&store, &CpScope::All, "ferrum", Some(&snapshot), None)
                    .await;
            assert_eq!(polled, vec!["ferrum", "tenant-z"]);
            assert_eq!(RETAINED_NAMESPACE_SCANS.get(), 1);
        });
    }

    #[test]
    fn namespace_discovery_failure_withholds_retained_and_fallback_values() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_, logs) = crate::modes::database::tests::capture_logs(|| {
            runtime.block_on(async {
                let store = DatabaseStore::connect_offline_with_pool_config(
                    "sqlite",
                    "sqlite::memory:",
                    &[],
                    DbPoolConfig::default(),
                )
                .await
                .unwrap();
                // Closed pools fail immediately, with no live database or DNS.
                store.pool().close().await;
                let fallback = "'fallback-canary\"\\\n";
                let retained = vec!["'retained-canary\"\\\nvalue".to_string()];
                assert_eq!(
                    resolve_polled_namespaces(&store, &CpScope::All, fallback, None, None).await,
                    vec![fallback.to_string()]
                );
                assert_eq!(
                    resolve_polled_namespaces(
                        &store,
                        &CpScope::All,
                        fallback,
                        None,
                        Some(&retained),
                    )
                    .await,
                    retained
                );
            });
        });

        assert_eq!(
            logs.matches("authoritative namespace discovery failed")
                .count(),
            2
        );
        assert!(logs.contains("scope=All"), "{logs}");
        assert!(logs.contains("FERRUM_NAMESPACE="), "{logs}");
        assert!(logs.contains("keeping previous 1 namespace(s)"), "{logs}");
        assert!(!logs.contains("fallback-canary"), "{logs}");
        assert!(!logs.contains("retained-canary"), "{logs}");
    }

    #[test]
    fn rejected_snapshot_emits_field_and_reason_without_resource_values() {
        let mut proxy = make_proxy("'proxy-canary");
        proxy.upstream_id = Some("'upstream-canary".to_string());
        let config = GatewayConfig {
            proxies: vec![proxy],
            ..Default::default()
        };
        let (result, logs) = crate::modes::database::tests::capture_logs(|| {
            reject_invalid_cp_full_snapshot(&config)
        });

        let error = result.unwrap_err();
        assert!(crate::modes::is_poll_validation_rejection(&error));
        assert!(logs.contains("CP full config rejected"), "{logs}");
        assert!(logs.contains("upstream"), "{logs}");
        assert!(!logs.contains("proxy-canary"), "{logs}");
        assert!(!logs.contains("upstream-canary"), "{logs}");
    }

    fn empty_incremental() -> IncrementalResult {
        IncrementalResult {
            added_or_modified_proxies: vec![],
            removed_proxy_ids: vec![],
            added_or_modified_consumers: vec![],
            removed_consumer_ids: vec![],
            added_or_modified_plugin_configs: vec![],
            removed_plugin_config_ids: vec![],
            added_or_modified_upstreams: vec![],
            removed_upstream_ids: vec![],
            sequence_cursor: 0,
            poll_timestamp: UtcTimestamp::now(),
        }
    }

    fn make_proxy(id: &str) -> Proxy {
        Proxy {
            labels: Default::default(),
            id: id.to_string(),
            namespace: default_namespace(),
            name: None,
            hosts: vec![],
            listen_path: Some(format!("/{id}")),
            backend_scheme: Some(BackendScheme::Http),
            dispatch_kind: DispatchKind::from(BackendScheme::Http),
            backend_host: "localhost".to_string(),
            backend_port: 8080,
            backend_path: None,
            strip_listen_path: true,
            preserve_host_header: false,
            backend_connect_timeout_ms: 5000,
            backend_read_timeout_ms: 30000,
            backend_write_timeout_ms: 30000,
            backend_tls_client_cert_path: None,
            backend_tls_client_key_path: None,
            backend_tls_verify_server_cert: true,
            backend_tls_server_ca_cert_path: None,
            resolved_tls: Default::default(),
            dispatch_port_overrides: None,
            dispatch_port_override_fallback: None,
            dns_override: None,
            dns_cache_ttl_seconds: None,
            auth_mode: AuthMode::Single,
            plugins: vec![],
            pool_idle_timeout_seconds: None,
            pool_enable_http_keep_alive: None,
            pool_enable_http2: None,
            pool_tcp_keepalive_seconds: None,
            pool_http2_keep_alive_interval_seconds: None,
            pool_http2_keep_alive_timeout_seconds: None,
            pool_http2_initial_stream_window_size: None,
            pool_http2_initial_connection_window_size: None,
            pool_http2_adaptive_window: None,
            pool_http2_max_frame_size: None,
            pool_http2_max_concurrent_streams: None,
            pool_http3_connections_per_backend: None,
            h2_upgrade_policy: None,
            pool_http1_max_pending_requests: None,
            upstream_id: None,
            upstream_subset: None,
            api_spec_id: None,
            circuit_breaker: None,
            retry: None,
            response_body_mode: ResponseBodyMode::default(),
            listen_port: None,
            frontend_tls: false,
            passthrough: false,
            udp_idle_timeout_seconds: 60,
            tcp_idle_timeout_seconds: Some(300),
            websocket_idle_timeout_seconds: None,
            websocket_permessage_deflate: Default::default(),
            allow_path_parameters: false,
            allowed_methods: None,
            allowed_ws_origins: vec![],
            udp_max_response_amplification_factor: None,
            stream_proxy_protocol: None,
            backend_proxy_protocol: None,
            stream_match: None,
            compiled_stream_match: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
            pending_limit_scope: None,
        }
    }

    fn make_consumer(id: &str) -> Consumer {
        Consumer {
            labels: Default::default(),
            id: id.to_string(),
            namespace: default_namespace(),
            username: format!("user_{id}"),
            custom_id: None,
            credentials: std::collections::HashMap::new(),
            acl_groups: Vec::new(),
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }
    }

    #[test]
    fn cp_full_snapshot_rejects_dangling_upstream_reference() {
        let mut proxy = make_proxy("dangling-upstream");
        proxy.upstream_id = Some("missing-upstream".to_string());
        let config = GatewayConfig {
            proxies: vec![proxy],
            ..Default::default()
        };

        let error = reject_invalid_cp_full_snapshot(&config)
            .expect_err("CP full snapshot must reject a dangling upstream reference");

        // Issue #2158: the rejection must carry the typed marker so the CP poll
        // loop classifies it as a reachable-but-invalid snapshot (keeping admin
        // writable) rather than a connectivity failure (which fails closed).
        assert!(
            crate::modes::is_poll_validation_rejection(&error),
            "CP full-snapshot rejection must be a typed ConfigValidationRejection: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("CP configuration validation failed"),
            "unexpected error: {error}"
        );
    }

    /// Scripted incremental source for the escalation cases. Inline because
    /// `IncrementalFullReloadRequired`'s constructors are crate-private.
    /// `hard-*` fails with a connectivity error, `esc-*` yields once and then
    /// escalates, `gap-*` has a cursor its change log cannot serve, and anything
    /// else yields a few times before succeeding.
    #[derive(Default)]
    struct EscalatingIncrementalSource {
        events: std::sync::Mutex<Vec<String>>,
    }

    impl EscalatingIncrementalSource {
        fn record(&self, event: String) {
            self.events.lock().unwrap().push(event);
        }

        fn events(&self) -> Vec<String> {
            self.events.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl CpIncrementalLoadSource for EscalatingIncrementalSource {
        async fn load_incremental_config(
            &self,
            namespace: &str,
            after_sequence: u64,
        ) -> Result<IncrementalResult, anyhow::Error> {
            self.record(format!("start:{namespace}"));
            if namespace.starts_with("hard-") {
                return Err(anyhow::anyhow!("scripted connectivity failure"));
            }
            if namespace.starts_with("gap-") {
                return Err(crate::config::db_backend::ChangeLogCursorUnusable::error(
                    format!(
                        "config change cursor {after_sequence} for namespace {namespace:?} is \
                         behind retained sequence 9"
                    ),
                ));
            }
            if namespace.starts_with("esc-") {
                tokio::task::yield_now().await;
                return Err(anyhow::Error::new(
                    crate::config::db_backend::IncrementalFullReloadRequired::for_consumer_changes(
                        namespace,
                    ),
                ));
            }
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            self.record(format!("done:{namespace}"));
            Ok(IncrementalResult {
                added_or_modified_proxies: Vec::new(),
                removed_proxy_ids: Vec::new(),
                added_or_modified_consumers: Vec::new(),
                removed_consumer_ids: Vec::new(),
                added_or_modified_plugin_configs: Vec::new(),
                removed_plugin_config_ids: Vec::new(),
                added_or_modified_upstreams: Vec::new(),
                removed_upstream_ids: Vec::new(),
                sequence_cursor: after_sequence + 1,
                poll_timestamp: UtcTimestamp::now(),
            })
        }
    }

    fn namespace_list(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    async fn expect_escalation(
        source: &EscalatingIncrementalSource,
        namespaces: &[String],
        concurrency: usize,
    ) {
        let result =
            load_incremental_config_multi(source, namespaces, &HashMap::new(), concurrency).await;
        let Err(error) = result else {
            panic!("an escalating namespace must fail the multi-namespace incremental poll");
        };
        assert!(
            crate::config::db_backend::is_incremental_full_reload_required(&error),
            "the escalation must be the poll's error: {error}"
        );
    }

    /// The cursor stays where it is until a full reload, so namespaces that
    /// still load must not hide it: this one would keep its old configuration.
    #[tokio::test]
    async fn an_unusable_change_log_cursor_fails_the_whole_multi_ns_poll() {
        let namespaces = namespace_list(&["ok-a", "gap-b", "ok-c"]);
        for concurrency in [1, CP_NAMESPACE_LOAD_CONCURRENCY_MAX] {
            let source = EscalatingIncrementalSource::default();
            let result =
                load_incremental_config_multi(&source, &namespaces, &HashMap::new(), concurrency)
                    .await;
            let Err(error) = result else {
                panic!("the poll must fall back to a full reload");
            };
            assert_eq!(
                crate::config::db_backend::incremental_fallback_reason(&error),
                "cursor behind the retained change log"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_multi_ns_incremental_escalation_still_wins_over_hard_errors() {
        // A hard failure before the escalation must not mask it: the CP still
        // runs its same-tick full reload, exactly as the serial loop did. The
        // later namespace was already admitted in the window, so it is drained
        // to completion rather than dropped mid-query.
        let source = EscalatingIncrementalSource::default();
        let namespaces = namespace_list(&["hard-a", "esc-b", "ok-c"]);
        expect_escalation(&source, &namespaces, CP_NAMESPACE_LOAD_CONCURRENCY_MAX).await;
        let events = source.events();
        assert!(events.contains(&"start:hard-a".to_string()), "{events:?}");
        assert!(events.contains(&"done:ok-c".to_string()), "{events:?}");
    }

    #[tokio::test]
    async fn serial_budget_escalation_never_starts_later_namespaces() {
        let source = EscalatingIncrementalSource::default();
        let namespaces = namespace_list(&["esc-0", "ok-1"]);
        expect_escalation(&source, &namespaces, 1).await;
        assert_eq!(
            source.events(),
            vec!["start:esc-0".to_string()],
            "a budget of one must not admit a namespace after the escalation"
        );
    }

    #[tokio::test]
    async fn escalation_drains_started_loads_and_admits_no_more() {
        let source = EscalatingIncrementalSource::default();
        let namespaces = namespace_list(&["esc-0", "ok-1", "ok-2", "ok-3"]);
        expect_escalation(&source, &namespaces, 2).await;
        let events = source.events();
        assert!(
            events.contains(&"start:ok-1".to_string()) && events.contains(&"done:ok-1".to_string()),
            "the load already in flight must be awaited to completion: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| event.ends_with("ok-2") || event.ends_with("ok-3")),
            "namespaces outside the window must never start: {events:?}"
        );
    }

    #[test]
    fn partial_multi_ns_full_load_advances_loaded_at_from_first_success() {
        // Drive the same pure aggregator `load_full_config_multi` uses: an old
        // previous snapshot, a failed first namespace, then a successful later
        // namespace with a fixed fresh stamp. Failed-ns LKG is retained,
        // successful-ns resources are replaced, and the combined snapshot must
        // carry the fresh stamp (not previous.loaded_at).
        let old_loaded_at: UtcTimestamp = "2020-01-01T00:00:00Z".parse().unwrap();
        let fresh_loaded_at: UtcTimestamp = "2026-07-26T12:00:00Z".parse().unwrap();

        let mut previous = GatewayConfig {
            loaded_at: old_loaded_at,
            ..Default::default()
        };
        let mut a_old = make_proxy("a-old");
        a_old.namespace = "ns-a".to_string();
        let mut b_old = make_proxy("b-old");
        b_old.namespace = "ns-b".to_string();
        previous.proxies.push(a_old);
        previous.proxies.push(b_old);

        let mut ns_b = GatewayConfig {
            loaded_at: fresh_loaded_at,
            ..Default::default()
        };
        let mut b_new = make_proxy("b-new");
        b_new.namespace = "ns-b".to_string();
        ns_b.proxies.push(b_new);

        let mut acc = MultiNsFullLoadAcc::new();
        acc.apply_failed(&previous, "ns-a");
        acc.apply_success("ns-b", ns_b);
        let outcome = acc
            .finish(&previous, None)
            .expect("partial reload must succeed when at least one namespace loads");

        assert_eq!(
            outcome.config.loaded_at, fresh_loaded_at,
            "combined snapshot must use the first successful namespace stamp, not previous.loaded_at"
        );
        assert_ne!(outcome.config.loaded_at, old_loaded_at);
        assert!(
            outcome.config.proxies.iter().any(|p| p.id == "a-old"),
            "failed first namespace must retain last-known-good resources from previous"
        );
        assert!(
            outcome.config.proxies.iter().any(|p| p.id == "b-new"),
            "later successful namespace must apply refreshed resources"
        );
        assert!(
            !outcome.config.proxies.iter().any(|p| p.id == "b-old"),
            "refreshed namespace must not keep stale resources"
        );
        assert_eq!(outcome.refreshed_namespaces, vec!["ns-b".to_string()]);
        assert_eq!(outcome.failed_namespaces, vec!["ns-a".to_string()]);
        assert!(outcome.rejected_namespaces.is_empty());
        assert!(
            outcome.config.mesh.is_none(),
            "DB multi full-load finalize must clear mesh for overlay re-merge"
        );
    }

    fn make_stream_proxy(id: &str, namespace: &str, listen_port: u16) -> Proxy {
        let mut proxy = make_proxy(id);
        proxy.namespace = namespace.to_string();
        proxy.backend_scheme = Some(BackendScheme::Tcp);
        proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
        proxy.listen_path = None;
        proxy.listen_port = Some(listen_port);
        proxy
    }

    #[test]
    fn cp_full_snapshot_allows_same_stream_port_in_different_namespaces() {
        for (id, namespace) in [("tcp-a", "tenant-a"), ("tcp-b", "tenant-b")] {
            let config = GatewayConfig {
                proxies: vec![make_stream_proxy(id, namespace, 15432)],
                ..Default::default()
            };

            prepare_cp_full_snapshot(config)
                .expect("each namespace slice must validate independently");
        }
    }

    #[test]
    fn cp_full_snapshot_rejects_same_stream_port_in_one_namespace() {
        let config = GatewayConfig {
            proxies: vec![
                make_stream_proxy("tcp-a", "tenant-a", 15432),
                make_stream_proxy("tcp-b", "tenant-a", 15432),
            ],
            ..Default::default()
        };

        prepare_cp_full_snapshot(config)
            .expect_err("same-namespace stream listen-port conflicts must be rejected");
    }

    #[test]
    fn cp_incremental_validation_allows_same_stream_port_across_namespaces() {
        let mut config = GatewayConfig {
            proxies: vec![make_stream_proxy("tcp-a", "tenant-a", 15432)],
            ..Default::default()
        };
        let mut delta = empty_incremental();
        delta.added_or_modified_proxies = vec![make_stream_proxy("tcp-b", "tenant-b", 15432)];
        apply_incremental_to_config(&mut config, delta);

        let errors = collect_rejecting_cp_incremental_errors(
            &config,
            &["tenant-a".to_string(), "tenant-b".to_string()],
        );

        assert!(
            errors.is_empty(),
            "cross-namespace stream ports must validate independently: {errors:?}"
        );
    }

    #[test]
    fn cp_incremental_validation_reads_only_the_changed_namespaces() {
        // `tenant-a` holds a conflict that would be refused if it were checked;
        // a delta for `tenant-b` neither causes nor repairs it.
        let config = GatewayConfig {
            proxies: vec![
                make_stream_proxy("tcp-a", "tenant-a", 15432),
                make_stream_proxy("tcp-b", "tenant-a", 15432),
                make_stream_proxy("tcp-c", "tenant-b", 15432),
            ],
            ..Default::default()
        };

        let untouched = collect_rejecting_cp_incremental_errors(&config, &["tenant-b".to_string()]);
        assert!(
            untouched.is_empty(),
            "a namespace outside the delta must not be validated again: {untouched:?}"
        );

        let changed = collect_rejecting_cp_incremental_errors(&config, &["tenant-a".to_string()]);
        assert!(
            changed
                .iter()
                .any(|error| error.starts_with("namespace \"tenant-a\":")),
            "the changed namespace must still be validated: {changed:?}"
        );
    }

    #[test]
    fn cp_incremental_validation_rejects_same_stream_port_in_one_namespace() {
        let config = GatewayConfig {
            proxies: vec![
                make_stream_proxy("tcp-a", "tenant-a", 15432),
                make_stream_proxy("tcp-b", "tenant-a", 15432),
            ],
            ..Default::default()
        };

        let errors = collect_rejecting_cp_incremental_errors(
            &config,
            &["tenant-a".to_string(), "tenant-b".to_string()],
        );

        assert!(
            errors
                .iter()
                .any(|error| error.contains("Duplicate listen_port \"15432\"")),
            "same-namespace conflict must still be rejected: {errors:?}"
        );
    }

    #[test]
    fn cp_incremental_validation_honors_custom_cluster_domain_for_gamma_private_vs_coexistence() {
        let mut gamma_proxy = make_proxy("istio-vs-gamma_service-reviews");
        gamma_proxy.namespace = "default".to_string();
        gamma_proxy.listen_path = Some("/".to_string());
        gamma_proxy.listen_port = None;
        gamma_proxy.hosts = vec!["reviews.default.svc.example.org".to_string()];

        let mut private_vs_proxy = make_proxy("istio-vs-reviews-private");
        private_vs_proxy.namespace = "default".to_string();
        private_vs_proxy.listen_path = Some("/".to_string());
        private_vs_proxy.listen_port = None;
        private_vs_proxy.hosts = vec!["reviews.default.svc.example.org".to_string()];

        let mesh = crate::modes::mesh::config::MeshConfig {
            virtual_service_http_routes: vec![
                crate::modes::mesh::config::MeshVirtualServiceHttpRoutes {
                    name: "gamma_default_reviews".to_string(),
                    namespace: "default".to_string(),
                    export_to: vec!["*".to_string()],
                    proxy_ids: vec![gamma_proxy.id.clone()],
                    authorized_cross_namespace_targets: Vec::new(),
                },
                crate::modes::mesh::config::MeshVirtualServiceHttpRoutes {
                    name: "reviews-private-vs".to_string(),
                    namespace: "default".to_string(),
                    export_to: vec![".".to_string()],
                    proxy_ids: vec![private_vs_proxy.id.clone()],
                    authorized_cross_namespace_targets: Vec::new(),
                },
            ],
            ..Default::default()
        };

        let base = GatewayConfig {
            mesh: Some(Box::new(mesh)),
            ..Default::default()
        };
        let mut default_delta = empty_incremental();
        default_delta.added_or_modified_proxies = vec![gamma_proxy, private_vs_proxy];

        // Combined composer path with two valid partitions: exercises multi-namespace
        // combined validation directly so dropping `cluster_domain` fails the test.
        let mut good_sibling_delta = empty_incremental();
        good_sibling_delta.added_or_modified_proxies =
            vec![make_stream_proxy("tcp-ok", "tenant-b", 15432)];
        let valid_partitions = HashMap::from([
            ("default".to_string(), default_delta.clone()),
            ("tenant-b".to_string(), good_sibling_delta),
        ]);
        let valid_namespaces = vec!["default".to_string(), "tenant-b".to_string()];
        let combined_ok = try_compose_combined_incremental_partitions_with_cluster_domain(
            &base,
            &valid_partitions,
            &valid_namespaces,
            "example.org",
        );
        assert!(
            combined_ok.is_some(),
            "combined CP incremental composer must accept two valid partitions with custom-domain GAMMA + private VS coexistence"
        );
        let combined_wrong_domain = try_compose_combined_incremental_partitions_with_cluster_domain(
            &base,
            &valid_partitions,
            &valid_namespaces,
            "cluster.local",
        );
        assert!(
            combined_wrong_domain.is_none(),
            "combined CP incremental composer must reject foreign DNS suffix under cluster.local"
        );

        // Per-namespace isolation pass: force combined pass to fail via an
        // invalid sibling namespace (`bad-ns`) so `default` runs through the
        // per-namespace validator.
        let mut bad_delta = empty_incremental();
        bad_delta.added_or_modified_proxies = vec![
            make_stream_proxy("tcp-a", "bad-ns", 15432),
            make_stream_proxy("tcp-b", "bad-ns", 15432),
        ];
        let partitions = HashMap::from([
            ("default".to_string(), default_delta),
            ("bad-ns".to_string(), bad_delta),
        ]);

        let ok_outcome =
            compose_incremental_partitions_with_cluster_domain(&base, &partitions, "example.org");
        assert!(
            ok_outcome.accepted.contains_key("default"),
            "per-namespace isolation pass must accept valid custom-domain GAMMA + private VS pair: {:?}",
            ok_outcome.rejected
        );
        assert!(
            ok_outcome.rejected.iter().any(|(ns, _)| ns == "bad-ns"),
            "invalid sibling namespace must remain rejected"
        );

        let wrong_domain_outcome =
            compose_incremental_partitions_with_cluster_domain(&base, &partitions, "cluster.local");
        assert!(
            !wrong_domain_outcome.accepted.contains_key("default"),
            "per-namespace isolation pass must reject foreign DNS suffix under cluster.local"
        );

        // End-to-end ConfigSync incremental publication: when an accepted
        // incremental delta introduces both custom-domain root proxies into
        // `default`, a connected ordinary ConfigSync DP receives the projected
        // FULL_SNAPSHOT (identical to a fresh subscriber, valid under default
        // `cluster.local`), while `mesh_update_tx` still receives the original
        // delta with both proxies.
        let config_arc = ArcSwap::from_pointee(base.clone());
        let publication_gate = CpPublicationGate::new();
        let broadcasts = crate::grpc::cp_server::NamespaceBroadcasts::new(8);
        let mut dp_rx = broadcasts.sender_for("default").subscribe();
        let dp_registry = crate::grpc::cp_server::DpNodeRegistry::new();
        let (mesh_update_tx, mut mesh_rx) =
            tokio::sync::broadcast::channel::<crate::grpc::mesh_server::MeshConfigBroadcast>(8);
        let mesh_registry = crate::grpc::mesh_registry::MeshNodeRegistry::new();
        let single_partition = HashMap::from([(
            "default".to_string(),
            partitions
                .get("default")
                .expect("default partition")
                .clone(),
        )]);
        let published = publish_cp_incremental_with_cluster_domain(
            &publication_gate,
            &config_arc,
            &single_partition,
            "v-gamma-coexist-1",
            1,
            crate::time_compat::UtcTimestamp::now(),
            &broadcasts,
            &dp_registry,
            &CpScope::All,
            &mesh_update_tx,
            &mesh_registry,
            &HashMap::new(),
            "example.org",
        );
        assert!(
            published.accepted.contains_key("default"),
            "custom-domain incremental publish must accept default partition"
        );
        let dp_update = dp_rx
            .try_recv()
            .expect("connected ConfigSync DP must receive projected FULL_SNAPSHOT");
        assert_eq!(
            dp_update.update_type, 0,
            "projection-affected namespace must publish FULL_SNAPSHOT (0) to connected DPs"
        );
        let connected_dp_cfg: GatewayConfig = serde_json::from_str(&dp_update.config_json)
            .expect("connected DP FULL_SNAPSHOT JSON deserializes");
        connected_dp_cfg
            .validate_unique_listen_paths()
            .expect("connected DP FULL_SNAPSHOT must pass default cluster.local validation");
        assert!(
            !connected_dp_cfg
                .proxies
                .iter()
                .any(|p| p.id == "istio-vs-gamma_service-reviews"),
            "connected DP must not receive coexisting producer GAMMA proxy"
        );
        assert!(
            connected_dp_cfg
                .proxies
                .iter()
                .any(|p| p.id == "istio-vs-reviews-private"),
            "connected DP must retain namespace-private VirtualService proxy"
        );
        // Compare against a fresh subscriber reading from the committed CP snapshot.
        let committed = config_arc.load_full();
        let fresh_filtered = CpGrpcServer::filter_config_to_namespace(&committed, "default");
        let fresh_tx = broadcasts.sender_for("fresh-compare");
        let mut fresh_rx = fresh_tx.subscribe();
        CpGrpcServer::broadcast_update(&fresh_tx, &fresh_filtered);
        let fresh_update = fresh_rx
            .try_recv()
            .expect("fresh subscriber snapshot emitted");
        let fresh_dp_cfg: GatewayConfig = serde_json::from_str(&fresh_update.config_json)
            .expect("fresh DP snapshot deserializes");
        assert_eq!(
            connected_dp_cfg
                .proxies
                .iter()
                .map(|p| &p.id)
                .collect::<Vec<_>>(),
            fresh_dp_cfg
                .proxies
                .iter()
                .map(|p| &p.id)
                .collect::<Vec<_>>(),
            "connected DP must converge to the exact same proxy set as a fresh subscriber"
        );
        assert_eq!(
            connected_dp_cfg
                .mesh
                .as_deref()
                .map(|m| &m.virtual_service_http_routes),
            fresh_dp_cfg
                .mesh
                .as_deref()
                .map(|m| &m.virtual_service_http_routes),
            "connected DP must converge to the exact same mesh route bindings as a fresh subscriber"
        );
        // Mesh channel still receives the original unstripped delta with both proxies.
        match mesh_rx
            .try_recv()
            .expect("mesh broadcast channel must receive original delta")
        {
            crate::grpc::mesh_server::MeshConfigBroadcast::Delta { result, .. } => {
                let mesh_ids: Vec<&str> = result
                    .added_or_modified_proxies
                    .iter()
                    .map(|p| p.id.as_str())
                    .collect();
                assert!(
                    mesh_ids.contains(&"istio-vs-gamma_service-reviews")
                        && mesh_ids.contains(&"istio-vs-reviews-private"),
                    "mesh delta must still carry both GAMMA and VS proxies: {mesh_ids:?}"
                );
            }
            crate::grpc::mesh_server::MeshConfigBroadcast::Full(_) => {
                panic!("expected MeshConfigBroadcast::Delta, got Full")
            }
        }
    }

    #[test]
    fn cp_rejected_delta_escalates_and_resets_after_full_reload_recovery() {
        let mut tracker = CpRejectedDeltaTracker::new(3);
        let sequences = HashMap::from([("tenant-a".to_string(), 10), ("tenant-b".to_string(), 20)]);

        assert!(!tracker.record_rejection(&sequences).should_escalate);
        assert!(!tracker.record_rejection(&sequences).should_escalate);
        let escalation = tracker.record_rejection(&sequences);
        assert!(escalation.should_escalate);
        assert_eq!(escalation.consecutive, 3);

        // The poll loop calls this after an accepted authoritative full reload.
        tracker.record_accepted();
        let after_recovery = tracker.record_rejection(&sequences);
        assert!(!after_recovery.should_escalate);
        assert_eq!(after_recovery.consecutive, 1);
    }

    #[test]
    fn published_deltas_advance_only_the_cursors_they_cover() {
        let load = |names: &[&str]| -> HashMap<String, IncrementalResult> {
            names
                .iter()
                .map(|name| (name.to_string(), empty_incremental()))
                .collect()
        };
        let cursors = |a, b, c| {
            HashMap::from([
                ("tenant-a".to_string(), a),
                ("tenant-b".to_string(), b),
                ("tenant-c".to_string(), c),
            ])
        };
        let next = cursors(11, 22, 33);
        let partitions = load(&["tenant-a", "tenant-b"]);

        // `tenant-a` published, `tenant-b` was rejected, `tenant-c` had no rows.
        let mut last = cursors(1, 2, 3);
        advance_published_change_sequences(&mut last, &next, &partitions, &load(&["tenant-a"]));
        assert_eq!(last, cursors(11, 2, 33));

        let mut last = cursors(1, 2, 3);
        advance_published_change_sequences(&mut last, &next, &partitions, &load(&[]));
        assert_eq!(last, cursors(1, 2, 3), "nothing was published");
    }

    /// An escalation reload that fails leaves the tick early. The accepted
    /// namespaces of that tick are already published, so their cursors must
    /// have moved by then.
    #[test]
    fn published_cursors_advance_before_the_escalation_reload() {
        let source = include_str!("control_plane.rs");
        let test_module = source
            .find("\n#[cfg(test)]\nmod tests")
            .expect("test module marker");
        let source = &source[..test_module];
        let publish = source
            .find("let compose = publish_cp_incremental(")
            .expect("incremental publication");
        let rejected = publish
            + source[publish..]
                .find("if !compose.rejected.is_empty() {")
                .expect("rejection handling");
        let published = &source[publish..rejected];
        assert!(published.contains("advance_published_change_sequences("));
        assert!(!published.contains("continue;"));
        // The definition and that one call.
        assert_eq!(
            source
                .matches("advance_published_change_sequences(")
                .count(),
            2
        );
    }

    #[test]
    fn cp_pool_swaps_reconcile_plugin_migrations_before_publication() {
        // Issue #2802: a CP DNS reconnect or failover can land on a database
        // whose custom-plugin schema lags the process binary.
        let source = include_str!("control_plane.rs");
        // Only production code: `include_str!` also embeds this test module,
        // whose needle literals would otherwise always match.
        let test_module = source
            .find("\n#[cfg(test)]\nmod tests")
            .expect("test module marker");
        let source = &source[..test_module];
        assert!(
            source.contains("async fn reconcile_plugin_migrations_after_cp_reconnect(")
                && source
                    .contains("handle_startup_plugin_migrations(db, auto_apply, \"cp-recovery\")"),
            "CP recovery must share the startup custom-plugin migration policy"
        );
        assert!(
            source
                .matches("plugin_migrations_need_reconcile = true;")
                .count()
                >= 2,
            "both DNS pool reconnect and failover must reset the migration gate"
        );
        for context in [
            "full_reload_reason.migration_gate_context()",
            "full_reload_reason.rejected_load_context()",
            "incremental load after pool reconnect",
            "full fallback load after pool reconnect",
            "validation-rejected full fallback load after pool reconnect",
            "database failover",
            "validation-rejected database failover load",
        ] {
            assert!(
                source.contains(context),
                "missing CP migration gate for {context}"
            );
        }
    }

    #[test]
    fn merge_discovered_namespaces_retains_current_snapshot_namespaces() {
        let merged = merge_discovered_namespaces(
            vec!["tenant-a".to_string()],
            &["tenant-b".to_string()],
            "ferrum",
        );
        assert_eq!(merged, vec!["tenant-a", "tenant-b"]);
    }

    #[test]
    fn merge_discovered_namespaces_uses_fallback_only_when_nothing_known() {
        let merged = merge_discovered_namespaces(Vec::new(), &[], "ferrum");
        assert_eq!(merged, vec!["ferrum"]);
    }

    #[test]
    fn retained_polled_namespaces_includes_resources_and_known_namespaces() {
        let mut proxy = make_proxy("p1");
        proxy.namespace = "tenant-a".to_string();
        let trust_domain = crate::identity::TrustDomain::new("tenant-c.local").unwrap();
        let trust_record = crate::config::gateway_trust::GatewayTrustBundleRecord::new(
            "tenant-c",
            "tenant-c",
            crate::modes::mesh::config::TrustBundleSet {
                local: crate::modes::mesh::config::TrustBundle {
                    trust_domain,
                    x509_authorities: Vec::new(),
                    jwt_authorities: Vec::new(),
                    refresh_hint_seconds: None,
                },
                federated: Vec::new(),
            },
        );
        let config = GatewayConfig {
            proxies: vec![proxy],
            known_namespaces: vec!["tenant-b".to_string()],
            gateway_trust_bundles: vec![trust_record],
            ..Default::default()
        };

        let retained = retained_polled_namespaces(&config);
        assert_eq!(retained, vec!["tenant-a", "tenant-b", "tenant-c"]);
    }

    #[test]
    fn restore_namespace_last_known_good_replaces_only_that_tenant() {
        let mut previous = GatewayConfig::default();
        let mut old_a = make_proxy("a-old");
        old_a.namespace = "ns-a".to_string();
        let mut old_b = make_proxy("b-old");
        old_b.namespace = "ns-b".to_string();
        previous.proxies.extend([old_a, old_b]);

        let mut loaded = GatewayConfig::default();
        let mut new_a = make_proxy("a-new");
        new_a.namespace = "ns-a".to_string();
        let mut new_b = make_proxy("b-new");
        new_b.namespace = "ns-b".to_string();
        loaded.proxies.extend([new_a, new_b]);

        restore_namespace_last_known_good(&mut loaded, &previous, "ns-b");

        assert!(
            loaded.proxies.iter().any(|p| p.id == "a-new"),
            "sibling namespace must keep the freshly loaded resources"
        );
        assert!(
            loaded.proxies.iter().any(|p| p.id == "b-old"),
            "demoted namespace must revert to last-known-good"
        );
        assert!(
            !loaded.proxies.iter().any(|p| p.id == "b-new"),
            "demoted namespace must not retain the unpublished load"
        );
    }

    #[test]
    fn standing_rejection_forces_full_reload_after_clean_incremental() {
        // Pin the #2158 recovery contract under per-tenant isolation: once
        // an incremental tick accepts (or finds nothing to apply) while
        // `config_rejected` is still set, the poll loop must schedule a full
        // reload rather than clearing the rejection tracker and leaving the
        // standing signal permanently stuck.
        let source = include_str!("control_plane.rs");
        let marker = "if config_rejected_poll.load(Ordering::Relaxed) {\n                                        force_full_reload = Some(FullReloadReason::StandingRejection);";
        assert!(
            source.matches(marker).count() >= 2,
            "empty-result and all-accepted incremental paths must force a full \
             reload while config_rejected is set"
        );
    }

    #[test]
    fn partition_incremental_routes_removed_ids_by_namespace_key() {
        let mut result = empty_incremental();
        result.removed_proxy_ids = vec![NamespacedResourceId::new("tenant-a", "p1")];

        let partitions = partition_incremental_by_namespace(result);
        let tenant_delta = partitions
            .get("tenant-a")
            .expect("removed proxy should be routed to its namespace");
        assert_eq!(
            tenant_delta.removed_proxy_ids,
            vec![NamespacedResourceId::new("tenant-a", "p1")]
        );
    }

    #[test]
    fn partition_incremental_routes_duplicate_consumer_ids_by_namespace() {
        let mut result = empty_incremental();
        result.removed_consumer_ids = vec![NamespacedResourceId::new("staging", "c1")];

        let partitions = partition_incremental_by_namespace(result);

        assert!(!partitions.contains_key("prod"));
        assert_eq!(
            partitions
                .get("staging")
                .expect("staging delete must retain its namespace")
                .removed_consumer_ids,
            vec![NamespacedResourceId::new("staging", "c1")]
        );
    }

    // apply_incremental_to_config

    fn in_namespace<T: serde::de::DeserializeOwned>(
        namespace: &str,
        id: &str,
        fields: serde_json::Value,
    ) -> T {
        let mut row = serde_json::json!({
            "id": id,
            "namespace": namespace,
            "created_at": "2026-05-05T12:00:00Z",
            "updated_at": "2026-05-05T12:00:00Z",
        });
        if let (Some(row), serde_json::Value::Object(fields)) = (row.as_object_mut(), fields) {
            row.extend(fields);
        }
        serde_json::from_value(row).expect("fixture row should deserialize")
    }

    fn upstream_in(namespace: &str, id: &str, port: u16) -> Upstream {
        in_namespace(
            namespace,
            id,
            serde_json::json!({"targets": [{"host": "backend.test", "port": port}]}),
        )
    }

    fn consumer_in(namespace: &str, id: &str, username: &str) -> Consumer {
        in_namespace(namespace, id, serde_json::json!({"username": username}))
    }

    fn plugin_in(namespace: &str, id: &str) -> PluginConfig {
        in_namespace(
            namespace,
            id,
            serde_json::json!({
                "plugin_name": "cors",
                "config": {},
                "scope": "proxy",
                "proxy_id": "p",
            }),
        )
    }

    fn proxy_in(namespace: &str, id: &str, port: u16, plugins: &[&str]) -> Proxy {
        let mut proxy = make_proxy(id);
        proxy.namespace = namespace.to_string();
        proxy.backend_port = port;
        proxy.plugins = plugins
            .iter()
            .map(|plugin| PluginAssociation {
                plugin_config_id: plugin.to_string(),
            })
            .collect();
        proxy
    }

    /// Issue #8260: however many namespaces change, only a touched collection
    /// is indexed, and only once.
    #[test]
    fn combined_incremental_indexes_each_touched_collection_once() {
        use crate::config::incremental_apply::take_index_builds;

        for namespace_count in [1, 10, 50] {
            let namespaces: Vec<String> =
                (0..namespace_count).map(|n| format!("ns-{n:02}")).collect();
            let base = GatewayConfig {
                upstreams: namespaces
                    .iter()
                    .map(|ns| upstream_in(ns, "up", 80))
                    .collect(),
                consumers: namespaces
                    .iter()
                    .map(|ns| consumer_in(ns, "c", "user"))
                    .collect(),
                ..Default::default()
            };
            let partitions: HashMap<String, IncrementalResult> = namespaces
                .iter()
                .map(|ns| {
                    let mut delta = empty_incremental();
                    delta.added_or_modified_upstreams = vec![upstream_in(ns, "up", 81)];
                    (ns.clone(), delta)
                })
                .collect();

            take_index_builds();
            let outcome = compose_incremental_partitions(&base, &partitions);
            let builds = take_index_builds();

            assert!(outcome.rejected.is_empty(), "{:?}", outcome.rejected);
            assert_eq!(outcome.accepted.len(), namespace_count);
            assert_eq!(builds, [std::any::type_name::<Upstream>()]);
            assert!(
                outcome
                    .config
                    .upstreams
                    .iter()
                    .all(|upstream| upstream.targets[0].port == 81)
            );
        }
    }

    /// The published snapshot is the composed candidate itself, stamped with the
    /// new mesh revision, and not a second copy of the configuration.
    #[test]
    fn incremental_publication_shares_the_composed_config() {
        let config_arc = ArcSwap::from_pointee(GatewayConfig {
            upstreams: vec![upstream_in("a", "up", 80)],
            mesh_revision: Some(MeshConfigRevision::new("authority", 5)),
            ..Default::default()
        });
        let mut delta = empty_incremental();
        delta.added_or_modified_upstreams = vec![upstream_in("a", "up", 81)];
        delta.sequence_cursor = 7;

        let outcome = cas_publish_incremental_partitions(
            &config_arc,
            &HashMap::from([("a".to_string(), delta)]),
            &HashMap::from([("a".to_string(), 5)]),
        );

        assert!(outcome.rejected.is_empty(), "{:?}", outcome.rejected);
        let published = config_arc.load_full();
        assert!(Arc::ptr_eq(&published, &outcome.config));
        assert_eq!(published.upstreams[0].targets[0].port, 81);
        assert_eq!(published.mesh_revision.as_ref().unwrap().sequence, 7);
    }

    /// The published snapshot is the edited candidate, so it must not keep the
    /// room of removed rows or the doubled room of one added row.
    #[test]
    fn incremental_publication_keeps_no_spare_capacity() {
        const COUNT: usize = 200;
        let stored = || GatewayConfig {
            upstreams: (0..COUNT)
                .map(|index| upstream_in("a", &format!("up-{index}"), 80))
                .collect(),
            ..Default::default()
        };
        let publish = |delta: IncrementalResult| {
            let config_arc = ArcSwap::from_pointee(stored());
            let outcome = cas_publish_incremental_partitions(
                &config_arc,
                &HashMap::from([("a".to_string(), delta)]),
                &HashMap::new(),
            );
            assert!(outcome.rejected.is_empty(), "{:?}", outcome.rejected);
            config_arc.load_full()
        };

        let mut removal = empty_incremental();
        removal.removed_upstream_ids = (1..COUNT)
            .map(|index| NamespacedResourceId::new("a", format!("up-{index}")))
            .collect();
        let published = publish(removal);
        assert_eq!(published.upstreams.len(), 1);
        assert!(published.upstreams.capacity() < COUNT / 2);

        let mut addition = empty_incremental();
        addition.added_or_modified_upstreams = vec![upstream_in("a", "new", 80)];
        let published = publish(addition);
        assert_eq!(published.upstreams.len(), COUNT + 1);
        assert!(published.upstreams.capacity() < COUNT + COUNT / 2);
    }

    /// Issue #8260: applying every partition in one pass gives exactly what one
    /// pass per namespace gives, row order included, and holds the same rows as
    /// a snapshot built from scratch from the stored state after the change.
    #[test]
    fn combined_incremental_equals_sequential_apply_and_full_rebuild() {
        let same_ids_in = |ns: &str| {
            (
                vec![
                    proxy_in(ns, "p", 80, &["kept", "dropped"]),
                    proxy_in(ns, "gone", 80, &[]),
                ],
                vec![consumer_in(ns, "c", "old"), consumer_in(ns, "gone", "gone")],
                vec![plugin_in(ns, "kept"), plugin_in(ns, "dropped")],
                vec![upstream_in(ns, "up", 80), upstream_in(ns, "gone", 80)],
            )
        };
        let mut base = GatewayConfig::default();
        // `idle` shares every id and must come through untouched.
        for ns in ["b", "idle", "a"] {
            let (proxies, consumers, plugins, upstreams) = same_ids_in(ns);
            base.proxies.extend(proxies);
            base.consumers.extend(consumers);
            base.plugin_configs.extend(plugins);
            base.upstreams.extend(upstreams);
        }

        // `a` updates and adds; its updated proxy still names the plugin that
        // the same delta removes.
        let mut delta_a = empty_incremental();
        delta_a.added_or_modified_proxies = vec![
            proxy_in("a", "p", 81, &["kept", "dropped"]),
            proxy_in("a", "new", 81, &[]),
        ];
        delta_a.removed_plugin_config_ids = vec![NamespacedResourceId::new("a", "dropped")];
        delta_a.added_or_modified_consumers =
            vec![consumer_in("a", "c", "new"), consumer_in("a", "c2", "c2")];
        delta_a.added_or_modified_upstreams = vec![upstream_in("a", "up", 81)];
        // `b` removes ids that `a` and `idle` keep, and adds.
        let mut delta_b = empty_incremental();
        delta_b.poll_timestamp = delta_a.poll_timestamp;
        delta_b.removed_proxy_ids = vec![NamespacedResourceId::new("b", "gone")];
        delta_b.removed_consumer_ids = vec![
            NamespacedResourceId::new("b", "c"),
            NamespacedResourceId::new("b", "gone"),
        ];
        delta_b.removed_upstream_ids = vec![NamespacedResourceId::new("b", "gone")];
        delta_b.added_or_modified_plugin_configs = vec![plugin_in("b", "new")];
        let poll_timestamp = delta_a.poll_timestamp;

        let mut sequential = base.clone();
        apply_incremental_to_config(&mut sequential, delta_a.clone());
        apply_incremental_to_config(&mut sequential, delta_b.clone());
        let mut combined = base.clone();
        apply_incremental_partitions_to_config_snapshot(&mut combined, [&delta_a, &delta_b]);
        assert_eq!(
            serde_json::to_value(&combined).expect("serialize combined"),
            serde_json::to_value(&sequential).expect("serialize sequential")
        );
        assert_eq!(combined.loaded_at, poll_timestamp);

        let (mut proxies, mut consumers, mut plugin_configs, mut upstreams) = same_ids_in("idle");
        proxies.extend([
            proxy_in("a", "p", 81, &["kept"]),
            proxy_in("a", "gone", 80, &[]),
            proxy_in("a", "new", 81, &[]),
            proxy_in("b", "p", 80, &["kept", "dropped"]),
        ]);
        consumers.extend([
            consumer_in("a", "c", "new"),
            consumer_in("a", "gone", "gone"),
            consumer_in("a", "c2", "c2"),
        ]);
        plugin_configs.extend([
            plugin_in("a", "kept"),
            plugin_in("b", "kept"),
            plugin_in("b", "dropped"),
            plugin_in("b", "new"),
        ]);
        upstreams.extend([
            upstream_in("a", "up", 81),
            upstream_in("a", "gone", 80),
            upstream_in("b", "up", 80),
        ]);
        let rebuilt = GatewayConfig {
            proxies,
            consumers,
            plugin_configs,
            upstreams,
            loaded_at: poll_timestamp,
            ..Default::default()
        };
        // A full load has its own row order; the rows are what must agree.
        let by_key = |mut config: GatewayConfig| {
            let fixed: UtcTimestamp = "2026-05-05T12:00:00Z".parse().unwrap();
            for proxy in &mut config.proxies {
                proxy.created_at = fixed;
                proxy.updated_at = fixed;
            }
            config
                .proxies
                .sort_by_key(|row| (row.namespace.clone(), row.id.clone()));
            config
                .consumers
                .sort_by_key(|row| (row.namespace.clone(), row.id.clone()));
            config
                .plugin_configs
                .sort_by_key(|row| (row.namespace.clone(), row.id.clone()));
            config
                .upstreams
                .sort_by_key(|row| (row.namespace.clone(), row.id.clone()));
            serde_json::to_value(&config).expect("serialize config")
        };
        assert_eq!(by_key(combined), by_key(rebuilt));
    }

    #[test]
    fn apply_incremental_empty_is_noop() {
        let mut config = GatewayConfig {
            proxies: vec![make_proxy("p1")],
            ..Default::default()
        };
        apply_incremental_to_config(&mut config, empty_incremental());
        assert_eq!(config.proxies.len(), 1);
    }

    #[test]
    fn apply_incremental_adds_proxy() {
        let mut config = GatewayConfig::default();
        let mut inc = empty_incremental();
        inc.added_or_modified_proxies = vec![make_proxy("new")];
        apply_incremental_to_config(&mut config, inc);
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.proxies[0].id, "new");
    }

    #[test]
    fn apply_incremental_removes_proxy() {
        let mut config = GatewayConfig {
            proxies: vec![make_proxy("p1"), make_proxy("p2")],
            ..Default::default()
        };
        let mut inc = empty_incremental();
        inc.removed_proxy_ids = vec![NamespacedResourceId::new("ferrum", "p1")];
        apply_incremental_to_config(&mut config, inc);
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.proxies[0].id, "p2");
    }

    #[test]
    fn apply_incremental_modifies_proxy() {
        let mut config = GatewayConfig {
            proxies: vec![make_proxy("p1")],
            ..Default::default()
        };
        let mut updated = make_proxy("p1");
        updated.backend_port = 9999;
        let mut inc = empty_incremental();
        inc.added_or_modified_proxies = vec![updated];
        apply_incremental_to_config(&mut config, inc);
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.proxies[0].backend_port, 9999);
    }

    #[test]
    fn apply_incremental_mixed_operations() {
        let mut config = GatewayConfig {
            proxies: vec![make_proxy("keep"), make_proxy("remove")],
            consumers: vec![make_consumer("c1")],
            ..Default::default()
        };
        let mut inc = empty_incremental();
        inc.removed_proxy_ids = vec![NamespacedResourceId::new("ferrum", "remove")];
        inc.added_or_modified_proxies = vec![make_proxy("added")];
        inc.removed_consumer_ids = vec![NamespacedResourceId::new("ferrum", "c1")];
        inc.added_or_modified_consumers = vec![make_consumer("c2")];
        apply_incremental_to_config(&mut config, inc);

        assert_eq!(config.proxies.len(), 2);
        assert!(config.proxies.iter().any(|p| p.id == "keep"));
        assert!(config.proxies.iter().any(|p| p.id == "added"));
        assert!(!config.proxies.iter().any(|p| p.id == "remove"));
        assert_eq!(config.consumers.len(), 1);
        assert_eq!(config.consumers[0].id, "c2");
    }

    #[test]
    fn apply_incremental_keys_consumers_by_namespace_and_id() {
        let mut prod = make_consumer("c1");
        prod.namespace = "prod".to_string();
        let mut staging = make_consumer("c1");
        staging.namespace = "staging".to_string();
        let mut updated_staging = staging.clone();
        updated_staging.username = "updated-staging".to_string();
        let mut config = GatewayConfig {
            consumers: vec![prod, staging],
            ..Default::default()
        };
        let mut inc = empty_incremental();
        inc.removed_consumer_ids = vec![NamespacedResourceId::new("staging", "c1")];
        inc.added_or_modified_consumers = vec![updated_staging];

        apply_incremental_to_config(&mut config, inc);

        assert_eq!(config.consumers.len(), 2);
        assert_eq!(
            config
                .consumers
                .iter()
                .find(|consumer| consumer.namespace == "prod")
                .expect("prod consumer must remain")
                .username,
            "user_c1"
        );
        assert_eq!(
            config
                .consumers
                .iter()
                .find(|consumer| consumer.namespace == "staging")
                .expect("staging consumer must be updated")
                .username,
            "updated-staging"
        );
    }

    #[test]
    fn apply_incremental_keys_proxies_by_namespace_and_id() {
        let mut prod = make_proxy("shared");
        prod.namespace = "prod".to_string();
        let mut staging = make_proxy("shared");
        staging.namespace = "staging".to_string();
        let mut updated_staging = staging.clone();
        updated_staging.backend_port = 9999;
        let mut config = GatewayConfig {
            proxies: vec![prod, staging],
            ..Default::default()
        };
        let mut inc = empty_incremental();
        inc.added_or_modified_proxies = vec![updated_staging];

        apply_incremental_to_config(&mut config, inc);

        assert_eq!(config.proxies.len(), 2);
        assert_eq!(
            config
                .proxies
                .iter()
                .find(|proxy| proxy.namespace == "prod")
                .expect("prod proxy must remain")
                .backend_port,
            8080
        );
        assert_eq!(
            config
                .proxies
                .iter()
                .find(|proxy| proxy.namespace == "staging")
                .expect("staging proxy must be updated")
                .backend_port,
            9999
        );
    }

    // Regression: prior to this fix, CP mode used `tokio::select!` over the
    // admin/HTTPS/gRPC listener handles. The first listener to exit (panic
    // or otherwise) short-circuited the select and dropped the inner
    // async blocks for the others. Those `JoinHandle`s were *moved* into
    // the cancelled inner blocks, so dropping them detached the still
    // serving listener tasks rather than aborting them. The function then
    // returned, the runtime tore down at the binary boundary, and the
    // detached listeners died abruptly mid-flight — DPs subscribing to
    // the gRPC stream saw their connections cut without a graceful
    // shutdown signal.
    //
    // The fix routes the listener handles through fallible CP supervision
    // (and file-mode's await helpers), which both:
    //   1. Awaits ALL handles concurrently so a single exit does not
    //      strand the others; and
    //   2. Fires shutdown on the first unexpected failure so the remaining
    //      listeners observe the shared shutdown watch channel via their
    //      own subscribers and exit promptly.
    //
    // This test models that with three fake CP listeners (admin_http,
    // grpc, admin_https). One panics; the other two must still drain
    // cleanly through the watch trigger. Bound the wait at 2 s — without
    // the trigger, the remaining listeners would block forever on their
    // watch receivers.
    #[tokio::test]
    async fn cp_shutdown_drains_remaining_listeners_when_one_panics() {
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let drained_listeners = Arc::new(AtomicUsize::new(0));

        let mut admin_http_rx = shutdown_tx.subscribe();
        let admin_http_drained = Arc::clone(&drained_listeners);
        let admin_http = tokio::spawn(async move {
            admin_http_rx
                .changed()
                .await
                .expect("shutdown sender must stay alive");
            admin_http_drained.fetch_add(1, Ordering::Relaxed);
            Ok::<(), anyhow::Error>(())
        });

        let grpc = tokio::spawn(async {
            panic!("simulated gRPC listener crash");
        });

        let mut admin_https_rx = shutdown_tx.subscribe();
        let admin_https_drained = Arc::clone(&drained_listeners);
        let admin_https = tokio::spawn(async move {
            admin_https_rx
                .changed()
                .await
                .expect("shutdown sender must stay alive");
            admin_https_drained.fetch_add(1, Ordering::Relaxed);
            Ok::<(), anyhow::Error>(())
        });

        let listener_handles = vec![
            ("CP admin HTTP listener".to_string(), admin_http),
            ("CP gRPC server".to_string(), grpc),
            ("CP admin HTTPS listener".to_string(), admin_https),
        ];

        let result = wait_for_cp_listeners_until_shutdown_or_exit(
            listener_handles,
            shutdown_tx,
            Duration::from_secs(2),
        )
        .await;

        let err = result.expect_err("the gRPC listener panicked, helper must return Err");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("panicked"),
            "error should report panic; got {rendered}",
        );
        assert_eq!(
            drained_listeners.load(Ordering::Relaxed),
            2,
            "both remaining listeners must observe shutdown and drain",
        );
    }

    // Sanity: when no listener fails and the shared shutdown watch is
    // simply set to true (the normal SIGTERM path), every listener's
    // own `.subscribe()` receiver fires `changed()` and supervision
    // returns Ok. This verifies the "happy path" is preserved end-to-end.
    #[tokio::test]
    async fn cp_shutdown_drains_all_listeners_on_signal() {
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let mut admin_http_rx = shutdown_tx.subscribe();
        let admin_http = tokio::spawn(async move {
            let _ = admin_http_rx.changed().await;
            Ok::<(), anyhow::Error>(())
        });
        let mut grpc_rx = shutdown_tx.subscribe();
        let grpc = tokio::spawn(async move {
            let _ = grpc_rx.changed().await;
            Ok::<(), anyhow::Error>(())
        });
        let mut admin_https_rx = shutdown_tx.subscribe();
        let admin_https = tokio::spawn(async move {
            let _ = admin_https_rx.changed().await;
            Ok::<(), anyhow::Error>(())
        });

        // Fire shutdown after spawning so the listeners are already
        // parked on changed() — models the SIGTERM path.
        shutdown_tx.shutdown();

        let result = wait_for_cp_listeners_until_shutdown_or_exit(
            vec![
                ("CP admin HTTP listener".to_string(), admin_http),
                ("CP gRPC server".to_string(), grpc),
                ("CP admin HTTPS listener".to_string(), admin_https),
            ],
            shutdown_tx,
            Duration::from_secs(2),
        )
        .await;
        result.expect("no listener failed; supervision must return Ok");
    }

    #[tokio::test]
    async fn cp_listener_wait_does_not_apply_drain_timeout_before_shutdown() {
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let mut listener_rx = shutdown_tx.subscribe();
        let listener = tokio::spawn(async move {
            while !*listener_rx.borrow() {
                if listener_rx.changed().await.is_err() {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        });

        let wait_shutdown_tx = shutdown_tx.clone();
        let wait = tokio::spawn(wait_for_cp_listeners_until_shutdown_or_exit(
            vec![("CP admin HTTP listener".to_string(), listener)],
            wait_shutdown_tx,
            Duration::from_millis(20),
        ));

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !wait.is_finished(),
            "CP listener wait must not return before shutdown just because the drain timeout elapsed",
        );

        shutdown_tx.shutdown();
        let result = tokio::time::timeout(Duration::from_secs(1), wait)
            .await
            .expect("CP listener wait should complete after shutdown")
            .expect("CP listener wait task should not panic");
        result.expect("graceful shutdown must return Ok");
    }

    #[tokio::test]
    async fn cp_listener_exit_triggers_shutdown_and_drains_siblings() {
        let (shutdown_tx, mut observed_shutdown) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let grpc = tokio::spawn(async { Ok::<(), anyhow::Error>(()) });

        let mut admin_http_rx = shutdown_tx.subscribe();
        let admin_http = tokio::spawn(async move {
            while !*admin_http_rx.borrow() {
                if admin_http_rx.changed().await.is_err() {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        });

        let result = wait_for_cp_listeners_until_shutdown_or_exit(
            vec![
                ("CP admin HTTP listener".to_string(), admin_http),
                ("CP gRPC server".to_string(), grpc),
            ],
            shutdown_tx,
            Duration::from_secs(1),
        )
        .await;

        let err = result.expect_err("unsolicited listener exit must return Err");
        assert!(
            format!("{err:#}").contains("exited unexpectedly"),
            "error should report unsolicited exit; got {err:#}",
        );

        observed_shutdown
            .changed()
            .await
            .expect("listener exit should send shutdown");
        assert!(
            *observed_shutdown.borrow(),
            "CP listener exit must flip the shared shutdown watch"
        );
    }

    // Regression for the equal-deadline race: an unsolicited listener exit
    // must preserve `first_error` through the drain timeout even when a
    // sibling never observes shutdown. The prior outer `select!` could see
    // the monitor-originated shutdown, start an equal `drain_timeout`, abort
    // the monitor, and return `Ok(())` — losing the failure.
    #[tokio::test]
    async fn cp_listener_exit_applies_drain_timeout_to_stuck_sibling() {
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let stuck =
            tokio::spawn(async { std::future::pending::<Result<(), anyhow::Error>>().await });
        let stuck_abort = stuck.abort_handle();
        let exited = tokio::spawn(async { Ok::<(), anyhow::Error>(()) });

        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_cp_listeners_until_shutdown_or_exit(
                vec![
                    ("stuck listener".to_string(), stuck),
                    ("exited listener".to_string(), exited),
                ],
                shutdown_tx,
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("listener-triggered shutdown must not wait forever on stuck siblings");

        assert!(
            started.elapsed() < Duration::from_millis(500),
            "listener-triggered drain should honor the configured timeout"
        );
        let err =
            result.expect_err("unsolicited exit must still surface as Err after drain timeout");
        assert!(
            format!("{err:#}").contains("exited unexpectedly"),
            "preserved failure must report unsolicited exit; got {err:#}",
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while !stuck_abort.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the stuck listener must be aborted at the drain deadline");
    }

    #[tokio::test]
    async fn cp_listener_error_with_stuck_sibling_returns_err_after_drain_timeout() {
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let stuck =
            tokio::spawn(async { std::future::pending::<Result<(), anyhow::Error>>().await });
        let failing =
            tokio::spawn(async { Err::<(), anyhow::Error>(anyhow::anyhow!("accept loop failed")) });

        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_cp_listeners_until_shutdown_or_exit(
                vec![
                    ("stuck listener".to_string(), stuck),
                    ("failing listener".to_string(), failing),
                ],
                shutdown_tx,
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("listener failure must not wait forever on stuck siblings");

        assert!(
            started.elapsed() < Duration::from_millis(500),
            "error-triggered drain should honor the configured timeout"
        );
        let err = result.expect_err("serve error must surface as Err after drain timeout");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("accept loop failed"),
            "preserved failure must include serve error; got {rendered}",
        );
    }

    #[tokio::test]
    async fn cp_operator_shutdown_with_stuck_listener_returns_ok_after_drain_timeout() {
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let stuck =
            tokio::spawn(async { std::future::pending::<Result<(), anyhow::Error>>().await });
        let mut draining_rx = shutdown_tx.subscribe();
        let draining = tokio::spawn(async move {
            while !*draining_rx.borrow() {
                if draining_rx.changed().await.is_err() {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        });

        shutdown_tx.shutdown();

        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_cp_listeners_until_shutdown_or_exit(
                vec![
                    ("stuck listener".to_string(), stuck),
                    ("draining listener".to_string(), draining),
                ],
                shutdown_tx,
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("operator shutdown must not wait forever on stuck listeners");

        assert!(
            started.elapsed() < Duration::from_millis(500),
            "operator drain should honor the configured timeout"
        );
        result.expect("SIGINT/SIGTERM plus stuck listener must stay Ok");
    }

    #[tokio::test]
    async fn cp_operator_shutdown_preserves_listener_error_when_sibling_stuck() {
        let (shutdown_tx, _shutdown_rx) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));

        let stuck =
            tokio::spawn(async { std::future::pending::<Result<(), anyhow::Error>>().await });
        let failing = tokio::spawn(async {
            Err::<(), anyhow::Error>(anyhow::anyhow!("failed during operator drain"))
        });

        shutdown_tx.shutdown();

        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_cp_listeners_until_shutdown_or_exit(
                vec![
                    ("stuck listener".to_string(), stuck),
                    ("failing listener".to_string(), failing),
                ],
                shutdown_tx,
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("operator shutdown must not wait forever on stuck listeners");

        assert!(
            started.elapsed() < Duration::from_millis(500),
            "operator drain should honor the configured timeout"
        );
        let err = result.expect_err(
            "listener failure during operator shutdown must not be lost to drain timeout",
        );
        assert!(
            format!("{err:#}").contains("failed during operator drain"),
            "preserved failure must include serve error; got {err:#}",
        );
    }
}
