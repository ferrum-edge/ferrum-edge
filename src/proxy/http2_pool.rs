//! HTTP/2 connection pool using hyper's HTTP/2 client directly.
//!
//! Provides proper HTTP/2 stream multiplexing over a single persistent TLS
//! connection, avoiding the connection-per-request churn that reqwest exhibits
//! under concurrent load. The shared `GenericPool` owns the DashMap, key reuse,
//! and cleanup sweep; this wrapper keeps the readiness and shard-selection logic.

use anyhow::Result;
use async_trait::async_trait;
use dashmap::DashMap;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing::{debug, warn};

/// Opt-in terminal diagnostics for the H2 benchmark investigation (#5588).
/// Enable only `ferrum_h2_observe=debug`, not protocol-wide frame tracing.
/// No peer, route, pool key, headers, payload, error text or GOAWAY debug bytes
/// are emitted. IDs identify driver lifetimes within this process only.
pub(super) struct H2DriverObservation {
    identity: Option<(u64, std::time::Instant)>,
    hop: &'static str,
}

static H2_OBSERVATION_EPOCH: OnceLock<std::time::Instant> = OnceLock::new();

impl H2DriverObservation {
    pub(super) fn new(hop: &'static str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let identity = if tracing::enabled!(target: "ferrum_h2_observe", tracing::Level::DEBUG) {
            H2_OBSERVATION_EPOCH.get_or_init(std::time::Instant::now);
            Some((
                NEXT_ID.fetch_add(1, Ordering::Relaxed),
                std::time::Instant::now(),
            ))
        } else {
            None
        };
        Self { identity, hop }
    }

    pub(super) fn finish(self, error: Option<&(dyn std::error::Error + 'static)>) {
        static TERMINATIONS: AtomicU64 = AtomicU64::new(0);
        let Some((connection_id, started)) = self.identity else {
            return;
        };
        // Counts continue after log suppression. Per-process, not per request.
        let sequence = TERMINATIONS.fetch_add(1, Ordering::Relaxed) + 1;
        if sequence > 512 {
            return;
        }
        let mut kind = if error.is_some() {
            "unclassified"
        } else {
            "ok"
        };
        let mut reason = "unavailable";
        let mut initiator = "unknown";
        let mut cause = error;
        for _ in 0..8 {
            let Some(current) = cause else { break };
            if let Some(h2) = current.downcast_ref::<h2::Error>() {
                kind = if h2.is_go_away() {
                    "goaway"
                } else if h2.is_reset() {
                    "reset"
                } else if h2.is_io() {
                    "io"
                } else {
                    "other"
                };
                initiator = if h2.is_remote() {
                    "remote"
                } else if h2.is_library() {
                    "local_library"
                } else if h2.is_go_away() || h2.is_reset() {
                    "local_user"
                } else {
                    "unknown"
                };
                reason = match h2.reason().map(u32::from) {
                    Some(0) => "NO_ERROR",
                    Some(1) => "PROTOCOL_ERROR",
                    Some(2) => "INTERNAL_ERROR",
                    Some(3) => "FLOW_CONTROL_ERROR",
                    Some(4) => "SETTINGS_TIMEOUT",
                    Some(5) => "STREAM_CLOSED",
                    Some(6) => "FRAME_SIZE_ERROR",
                    Some(7) => "REFUSED_STREAM",
                    Some(8) => "CANCEL",
                    Some(9) => "COMPRESSION_ERROR",
                    Some(10) => "CONNECT_ERROR",
                    Some(11) => "ENHANCE_YOUR_CALM",
                    Some(12) => "INADEQUATE_SECURITY",
                    Some(13) => "HTTP_1_1_REQUIRED",
                    Some(_) => "unknown",
                    None => "unavailable",
                };
                break;
            }
            cause = current.source();
        }
        debug!(target: "ferrum_h2_observe",
            hop = self.hop, connection_id, sequence,
            monotonic_ns = H2_OBSERVATION_EPOCH.get().map(|epoch| epoch.elapsed().as_nanos() as u64),
            lifetime_ns = started.elapsed().as_nanos() as u64,
            kind, reason, initiator, limit_reached = sequence == 512,
            "H2 driver terminated"
        );
    }
}

use crate::backend_conn_limit::{PooledConnectionAdmission, SharedBackendConnectionLimiter};
use crate::config::PoolConfig;
use crate::config::types::{GatewayConfig, Proxy};
use crate::dns::{DnsCache, DnsConfig};
use crate::pool::shard_fill::{ShardCreateBackoff, ShardCreateGuard, ShardFill, ShardRing};
use crate::pool::{
    GenericPool, PoolCreateCaller, PoolManager, SenderOrigin, pooled_h2_connection_accepts_streams,
};
use crate::proxy::body::{DirectH1RequestBody, DirectH2RequestBody};
use crate::tls::TlsPolicy;
use crate::tls::backend::{
    BackendSvidGeneration, BackendTlsConfigCache, OwnedBackendTlsConfigInputs,
    SvidGenerationMatcher, TlsError, append_backend_tls_pool_key_fields,
    append_http2_max_concurrent_streams_pool_key, append_optional_pool_key_component,
    append_pool_key_component, backend_svid_generation_for_client_cert,
    backend_tls_config_cache_key, pool_key_host_port_prefix, write_backend_host_port_prefix,
};

thread_local! {
    /// Reused per-thread buffer for direct H2 pool-key construction on the
    /// request hot path. Mirrors the zero-allocation strategy used by
    /// `CAPABILITY_KEY_BUF` in `backend_capabilities.rs` and `KEY_BUF` in
    /// `pool/mod.rs` so `get_sender()` performs zero `String` allocations on
    /// repeat cache-hit calls from the same tokio worker thread.
    ///
    /// The buffer is reset before each lookup. Owned `String` keys are still
    /// produced via `.clone()` at the moment of insert (cache miss path,
    /// `rr_counters` cold-start, error-variant payloads), so the allocation
    /// moves off the cache-hit fast path entirely.
    ///
    /// Cannot be borrowed across `await`. `with_http2_pool_key` and the
    /// pre-/post-await scopes in `get_sender` keep every `borrow_mut()`
    /// inside a synchronous block.
    static HTTP2_POOL_KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(128));
}

/// Multiplexed hyper H2 sender for the plain-HTTPS direct pool.
///
/// Body type is [`DirectH2RequestBody`]: ordinary unlimited uploads
/// (`FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=0`, no upload-completion gate, no
/// gRPC message counter) poll `Incoming` directly; limited / gated /
/// gRPC-observed uploads still wrap [`super::body::SizeLimitedIncoming`]
/// so in-path 413 enforcement is unchanged. The limiter treats
/// `max_bytes = 0` as deny-all — callers must never pass the operator
/// spelling `0` into it (issue #3942).
///
/// One checked-out direct-H2 transport.
///
/// Its socket is deliberately not exposed for a per-request post-EOS drain
/// check. The connection is multiplexed, so its send queue includes bytes from
/// every stream and cannot safely provide a write-timeout verdict for any one
/// request.
///
/// Deref/DerefMut to the sender so every existing `ready()` / `send_request()` /
/// `is_closed()` call site is unchanged; cloning is hyper's own sender clone.
#[derive(Clone, Debug)]
pub struct Http2Sender {
    inner: http2::SendRequest<DirectH2RequestBody>,
    /// The backend's current `SETTINGS_MAX_CONCURRENT_STREAMS`, kept current
    /// by this connection's driver. An open hyper HTTP/2 sender reports ready
    /// however many streams it carries, so this is what tells the pool that a
    /// backend allows no new streams (a draining limit of 0) or fewer than a
    /// frontend connection wants to pin.
    peer_max_streams: Arc<AtomicUsize>,
}

impl Http2Sender {
    pub(crate) fn new(
        inner: http2::SendRequest<DirectH2RequestBody>,
        peer_max_streams: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            inner,
            peer_max_streams,
        }
    }

    /// The backend's current `SETTINGS_MAX_CONCURRENT_STREAMS` as the
    /// connection driver last saw it.
    pub fn peer_max_concurrent_streams(&self) -> usize {
        self.peer_max_streams.load(Ordering::Relaxed)
    }

    /// No per-request socket is available for this multiplexed transport.
    pub(crate) fn backend_socket(
        &self,
    ) -> Option<Arc<crate::proxy::backend_send_queue::BackendSocketHandle>> {
        None
    }
}

impl std::ops::Deref for Http2Sender {
    type Target = http2::SendRequest<DirectH2RequestBody>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for Http2Sender {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Terminal protocol outcome for one DNS candidate.
///
/// For a route that can fall back to reqwest, negotiated HTTP/1.1 is a usable
/// backend capability result, not a failed address attempt. Keeping it in the
/// successful candidate channel prevents a later transport or handshake
/// failure from overwriting the downgrade signal.
///
/// Routes carrying a backend TLS SNI override are the exception and never
/// reach this variant: reqwest cannot apply a per-request SNI override, so
/// HTTP/1.1 is a candidate *failure* there and is returned through the error
/// channel so `connect_candidates` keeps scanning. Exhausting every candidate
/// that way still surfaces `Http2PoolError::BackendSelectedHttp1` (the last
/// failure is propagated verbatim), so the dispatcher's fail-closed SNI
/// handling is unchanged.
enum Http2CandidateOutcome {
    Established(Http2Sender),
    BackendSelectedHttp1 { pool_key: String },
}

/// Run `f` against a thread-local buffer pre-populated with the direct H2
/// pool key for `proxy` (no shard suffix). Callers can append `#<shard>`
/// via `write_http2_shard_key_inplace` using `buf.len()` as `base_len`.
///
/// The closure must be synchronous — the underlying `RefCell::borrow_mut`
/// cannot cross an `.await`. `now_or_never(...)` polling and DashMap
/// lookups are fine.
fn with_http2_pool_key<R>(
    proxy: &Proxy,
    global_pool_config: &PoolConfig,
    client_cert_path: Option<&str>,
    client_key_path: Option<&str>,
    svid_generation: Option<u64>,
    f: impl FnOnce(&mut String) -> R,
) -> R {
    HTTP2_POOL_KEY_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        write_http2_pool_key(
            &mut buf,
            &proxy.backend_host,
            proxy.backend_port,
            proxy,
            global_pool_config,
            client_cert_path,
            client_key_path,
            svid_generation,
        );
        f(&mut buf)
    })
}

#[allow(clippy::too_many_arguments)]
fn write_http2_pool_key(
    buf: &mut String,
    host: &str,
    port: u16,
    proxy: &Proxy,
    global_pool_config: &PoolConfig,
    client_cert_path: Option<&str>,
    client_key_path: Option<&str>,
    svid_generation: Option<u64>,
) {
    use std::fmt::Write;
    buf.clear();
    append_pool_key_component(buf, host);
    let _ = write!(buf, "|{port}|");
    append_optional_pool_key_component(buf, proxy.dns_override.as_deref());
    buf.push('|');
    // Subset name partitions H2 pools so two proxies that share
    // `(host, port, dns_override)` but select different DestinationRule
    // subsets cannot share an H2 sender even when their TLS material is
    // byte-identical. Empty when the proxy has no `upstream_subset`.
    append_optional_pool_key_component(buf, proxy.upstream_subset.as_deref());
    buf.push('|');
    // Effective `PoolConfig::for_proxy(...).http2_max_concurrent_streams` is
    // baked into the hyper builder (`max_concurrent_streams` +
    // `initial_max_send_streams`), so it must participate in pool identity.
    // Resolved here without cloning `PoolConfig`. Placed after subset and
    // before TLS fields so `SvidGenerationMatcher` still sees `|svidg=…` as
    // the final (pre-shard) segment. Effective `None` → `none` (unlimited)
    // so update/delete of a finite cap cannot reuse a connection built
    // under the prior limit; inherit-global and an explicit equal value
    // share a key.
    append_http2_max_concurrent_streams_pool_key(
        buf,
        global_pool_config.effective_http2_max_concurrent_streams(proxy),
    );
    buf.push('|');
    append_backend_tls_pool_key_fields(
        buf,
        &proxy.resolved_tls,
        client_cert_path,
        client_key_path,
        proxy.resolved_tls.verify_server_cert,
        svid_generation,
    );
}

fn pool_key_owned(
    proxy: &Proxy,
    svid_generation: Option<u64>,
    global_pool_config: &PoolConfig,
) -> String {
    let mut buf = String::with_capacity(128);
    write_http2_pool_key(
        &mut buf,
        &proxy.backend_host,
        proxy.backend_port,
        proxy,
        global_pool_config,
        proxy.resolved_tls.client_cert_path.as_deref(),
        proxy.resolved_tls.client_key_path.as_deref(),
        svid_generation,
    );
    buf
}

fn write_http2_shard_key_inplace(buf: &mut String, base_len: usize, shard: usize) {
    buf.truncate(base_len);
    buf.push('#');
    if shard < 10 {
        buf.push((b'0' + shard as u8) as char);
    } else {
        use std::fmt::Write;
        let _ = write!(buf, "{shard}");
    }
}

#[derive(Clone)]
struct Http2PoolManager {
    global_pool_config: PoolConfig,
    global_env_config: crate::config::EnvConfig,
    dns_cache: DnsCache,
    tls_policy: Option<Arc<TlsPolicy>>,
    crls: crate::tls::SharedCrlList,
    tls_configs: BackendTlsConfigCache,
    backend_svid_generation: BackendSvidGeneration,
    workload_svid_cert_path: Option<String>,
    /// Shared gateway-wide DestinationRule `connectionPool.tcp.maxConnections`
    /// counter. Installed once by `ProxyState` via
    /// [`Http2ConnectionPool::attach_backend_conn_limit`]; unset for focused
    /// tests and standalone callers, in which case no cap is ever enforced.
    /// Read only on the cold connection-establishment path.
    backend_conn_limit: OnceLock<SharedBackendConnectionLimiter>,
}

impl Http2PoolManager {
    async fn create_connection(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
    ) -> Result<Http2Sender, Http2PoolError> {
        let host = &proxy.backend_host;
        let port = proxy.backend_port;

        let dns_started = crate::plugins::otel_tracing::backend_attempt_clock();
        let candidates = self
            .dns_cache
            .resolve_candidates(
                host,
                proxy.dns_override.as_deref(),
                proxy.dns_cache_ttl_seconds,
            )
            .await
            .map_err(|e| Http2PoolError::BackendUnavailable {
                message: format!("DNS resolution failed for {}: {}", host, e),
                source: Some(BackendUnavailableSource::from_dns_error(&e)),
            })?;
        crate::plugins::otel_tracing::note_backend_dns_resolution_since(dns_started);

        let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
        let pool_config = self.global_pool_config.for_proxy(proxy);
        let tls_config = self.get_tls_config(proxy, svid_generation).await?;
        let connector = tokio_rustls::TlsConnector::from(tls_config);
        let server_name =
            crate::tls::backend::backend_tls_server_name_owned(&proxy.resolved_tls, host).map_err(
                |e| Http2PoolError::BackendUnavailable {
                    message: format!("Invalid server name: {}", e),
                    source: Some(BackendUnavailableSource::InvalidDnsName),
                },
            )?;
        let keepalive_override = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|m| m.get(&port))
            .and_then(|o| o.tcp_keepalive.as_ref());
        // DestinationRule `connectionPool.tcp.maxConnections`. Reserve the
        // physical-connection slot BEFORE any dial so an over-cap destination
        // never opens the socket, then hand the reservation to the spawned
        // connection driver: the slot is released when THIS H2 connection
        // closes (idle eviction, pool drain/clear, SVID drain, reload/delete,
        // shutdown, peer GOAWAY), not when the request that created it ends.
        // Reuse of the pooled connection takes no slot, so unlimited
        // multiplexed streams ride one admitted connection.
        //
        // Cap lookup is keyed by `proxy.backend_port` because
        // `resolve_backend_connection_proxy_for_target` mirrors a
        // `targetPort`-remapped service-port policy onto the dial port; the
        // counter lane still keys on the service port it stamped.
        let conn_admission = PooledConnectionAdmission::resolve(
            self.backend_conn_limit.get().map(|limiter| &**limiter),
            proxy,
            host,
            port,
        );
        let conn_slot = match conn_admission {
            Some(admission) => match admission.acquire() {
                Ok(slot) => Some(slot),
                Err(limit) => {
                    return Err(Http2PoolError::MaxConnectionsExceeded {
                        message: format!(
                            "direct HTTP/2 pool: {limit} for backend {}:{}",
                            admission.host(),
                            admission.policy_port()
                        ),
                    });
                }
            },
            None => None,
        };

        crate::dns::connect_candidates(&candidates, port, connect_timeout, |sock_addr| {
            let connector = connector.clone();
            let server_name = server_name.clone();
            let pool_config = &pool_config;
            // One reservation, cloned per candidate attempt: a failed attempt
            // drops its clone, so only an established connection keeps the slot.
            let conn_slot = conn_slot.clone();
            async move {
                let connect_started = crate::plugins::otel_tracing::backend_attempt_clock();
                let tcp = crate::socket_opts::connect_with_socket_opts(sock_addr)
                    .await
                    .map_err(|e| Http2PoolError::BackendUnavailable {
                        message: format!("Connection refused: {}", e),
                        source: Some(BackendUnavailableSource::Io(e)),
                    })?;
                crate::plugins::otel_tracing::note_backend_tcp_connect_since(connect_started);

                let _ = tcp.set_nodelay(true);
                // Honor the DestinationRule `connectionPool.tcp.tcpKeepalive`
                // per-port override on every candidate attempt, falling back
                // to the global pool keepalive. Keepalive is intentionally not
                // in the pool key, so the first materializer still wins.
                crate::socket_opts::apply_pooled_tcp_keepalive(
                    "http2_pool",
                    &tcp,
                    keepalive_override,
                    pool_config.enable_http_keep_alive,
                    pool_config.tcp_keepalive_seconds,
                );

                let tls_started = crate::plugins::otel_tracing::backend_attempt_clock();
                let mut tls_stream = connector.connect(server_name, tcp).await.map_err(|e| {
                    Http2PoolError::BackendUnavailable {
                        message: format!("TLS handshake failed: {}", e),
                        source: Some(BackendUnavailableSource::Tls(e)),
                    }
                })?;
                crate::plugins::otel_tracing::note_backend_tls_handshake_since(tls_started);
                crate::tls::raise_http_write_buffer_limit(tls_stream.get_mut().1);

                // A TCP-successful candidate is not usable by this pool until
                // it negotiates ALPN h2 and completes the HTTP/2 handshake.
                // Keep both phases inside the candidate attempt so a bad first
                // address cannot suppress a healthy later DNS answer.
                if !matches!(tls_stream.get_ref().1.alpn_protocol(), Some(b"h2")) {
                    let pool_key = self.pool_key_owned(proxy, svid_generation);
                    // Reqwest cannot apply a backend SNI override per request,
                    // so HTTP/1.1 is not a usable outcome for these routes.
                    // Keep scanning to prevent one candidate from downgrading
                    // the capability of a target that has a later H2 address.
                    if proxy.resolved_tls.sni.is_some() {
                        return Err(Http2PoolError::BackendSelectedHttp1 { pool_key });
                    }
                    return Ok(Http2CandidateOutcome::BackendSelectedHttp1 { pool_key });
                }

                let io = TokioIo::new(tls_stream);
                let builder = Self::build_h2_builder(pool_config);
                let (sender, mut conn) = builder.handshake(io).await.map_err(|e| {
                    Http2PoolError::BackendUnavailable {
                        message: format!("h2 handshake failed: {}", e),
                        source: Some(BackendUnavailableSource::Hyper(e)),
                    }
                })?;

                // ALPN has already proved H2 for this TLS candidate.
                let observation = H2DriverObservation::new("backend_h2_tls");
                let peer_max_streams = Arc::new(AtomicUsize::new(conn.current_max_send_streams()));
                let driver_peer_max_streams = Arc::clone(&peer_max_streams);
                tokio::spawn(async move {
                    // The `maxConnections` slot lives exactly as long as the
                    // connection driver, i.e. as long as the socket is open.
                    let _conn_slot = conn_slot;
                    let result = crate::proxy::grpc_proxy::drive_sampling_peer_max_streams(
                        &mut conn,
                        |conn| conn.current_max_send_streams(),
                        &driver_peer_max_streams,
                    )
                    .await;
                    observation.finish(result.as_ref().err().map(|e| e as &dyn std::error::Error));
                    if let Err(e) = result {
                        debug!("http2_pool: TLS connection closed: {}", e);
                    }
                });
                Ok(Http2CandidateOutcome::Established(Http2Sender::new(
                    sender,
                    peer_max_streams,
                )))
            }
        })
        .await
        .map(|(outcome, _)| match outcome {
            Http2CandidateOutcome::Established(sender) => Ok(sender),
            Http2CandidateOutcome::BackendSelectedHttp1 { pool_key } => {
                Err(Http2PoolError::BackendSelectedHttp1 { pool_key })
            }
        })
        .map_err(|error| match error {
            crate::dns::CandidateConnectError::TimedOut { last_addr } => {
                Http2PoolError::BackendTimeout {
                    message: format!(
                        "Connect timeout after {}ms establishing HTTP/2 to {}",
                        proxy.backend_connect_timeout_ms, last_addr
                    ),
                    source: Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backend HTTP/2 establishment timed out",
                    )),
                }
            }
            crate::dns::CandidateConnectError::Failed { last_addr, source } => {
                if crate::retry::is_port_exhaustion(&source) {
                    tracing::error!(
                        "http2_pool: PORT EXHAUSTION connecting to backend {}: {} — \
                         reduce outbound connection rate or increase net.ipv4.ip_local_port_range",
                        last_addr,
                        source
                    );
                } else {
                    warn!(
                        "http2_pool: all DNS candidates failed HTTP/2 establishment for backend {} \
                         (last={}): {}",
                        host, last_addr, source
                    );
                }
                source
            }
        })?
    }

    /// The direct-H2 pool's HTTP/2 client builder: the shared `PoolConfig`
    /// builder every H2 pool family uses.
    fn build_h2_builder(pool_config: &PoolConfig) -> http2::Builder<TokioExecutor> {
        crate::pool::hyper_h2_client_builder(pool_config)
    }

    /// Cached backend rustls config for this proxy's TLS identity. A miss is
    /// built once on the bounded TLS source executor and shared by every
    /// concurrent miss for the same identity; this Tokio worker never reads
    /// material.
    async fn get_tls_config(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
    ) -> Result<Arc<rustls::ClientConfig>, Http2PoolError> {
        let cache_key = self.tls_config_cache_key_owned(proxy, svid_generation);
        self.tls_configs
            .get_or_build(cache_key, || {
                let inputs = OwnedBackendTlsConfigInputs::for_pool(
                    proxy,
                    self.tls_policy.as_ref(),
                    &self.global_env_config,
                    &self.crls,
                );
                move || -> Result<rustls::ClientConfig, TlsError> {
                    let mut tls_config = inputs.builder().build_rustls()?;
                    // Advertise both `h2` and `http/1.1` — the backend picks.
                    // If it picks h2 we use this pool; if it picks http/1.1 the
                    // caller (`create_connection`) returns
                    // `BackendSelectedHttp1` so the dispatcher can route via
                    // reqwest. Advertising only `h2` would fail the handshake
                    // against h1-only servers with no graceful recovery.
                    tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                    Ok(tls_config)
                }
            })
            .await
            .map_err(backend_tls_config_error)
    }
}

#[async_trait]
impl PoolManager for Http2PoolManager {
    type Connection = Http2Sender;

    fn build_key(&self, proxy: &Proxy, host: &str, port: u16, shard: usize, buf: &mut String) {
        self.write_pool_key(
            buf,
            host,
            port,
            proxy,
            self.svid_generation_for_proxy(proxy),
        );
        let base_len = buf.len();
        write_http2_shard_key_inplace(buf, base_len, shard);
    }

    async fn create(&self, _key: &str, proxy: &Proxy) -> Result<Http2Sender> {
        self.create_connection(proxy, self.svid_generation_for_proxy(proxy))
            .await
            .map_err(anyhow::Error::from)
    }

    fn is_healthy(&self, conn: &Self::Connection) -> bool {
        !conn.is_closed()
    }

    fn destroy(&self, conn: Self::Connection) {
        drop(conn);
    }

    fn runtime_metrics_kind(&self) -> Option<crate::runtime_metrics::PoolKind> {
        Some(crate::runtime_metrics::PoolKind::Http2Direct)
    }
}

impl Http2PoolManager {
    fn current_svid_generation(&self) -> u64 {
        self.backend_svid_generation.load(Ordering::Acquire)
    }

    fn effective_client_cert_path<'a>(&'a self, proxy: &'a Proxy) -> Option<&'a str> {
        proxy.resolved_tls.effective_client_cert_path(
            self.global_env_config
                .backend_tls_client_cert_path
                .as_deref(),
        )
    }

    fn effective_client_key_path<'a>(&'a self, proxy: &'a Proxy) -> Option<&'a str> {
        proxy.resolved_tls.effective_client_key_path(
            self.global_env_config
                .backend_tls_client_key_path
                .as_deref(),
        )
    }

    fn write_pool_key(
        &self,
        buf: &mut String,
        host: &str,
        port: u16,
        proxy: &Proxy,
        svid_generation: Option<u64>,
    ) {
        write_http2_pool_key(
            buf,
            host,
            port,
            proxy,
            &self.global_pool_config,
            self.effective_client_cert_path(proxy),
            self.effective_client_key_path(proxy),
            svid_generation,
        );
    }

    fn pool_key_owned(&self, proxy: &Proxy, svid_generation: Option<u64>) -> String {
        let mut buf = String::with_capacity(128);
        self.write_pool_key(
            &mut buf,
            &proxy.backend_host,
            proxy.backend_port,
            proxy,
            svid_generation,
        );
        buf
    }

    fn tls_config_cache_key_owned(&self, proxy: &Proxy, svid_generation: Option<u64>) -> String {
        backend_tls_config_cache_key(
            &proxy.resolved_tls,
            self.effective_client_cert_path(proxy),
            self.effective_client_key_path(proxy),
            proxy.resolved_tls.verify_server_cert,
            svid_generation,
        )
    }

    fn svid_generation_for_proxy(&self, proxy: &Proxy) -> Option<u64> {
        backend_svid_generation_for_client_cert(
            self.effective_client_cert_path(proxy),
            self.workload_svid_cert_path.as_deref(),
            self.current_svid_generation(),
        )
    }
}

/// HTTP/2 connection pool for HTTPS backends.
pub struct Http2ConnectionPool {
    pool: Arc<GenericPool<Http2PoolManager>>,
    rr_counters: Arc<DashMap<String, Arc<AtomicUsize>>>,
    /// Shard keys whose create failed or was cancelled, with the failure time.
    /// Until the cooldown passes, a missing or closed preferred shard listed
    /// here is borrowed around without another create (a DestinationRule
    /// `maxConnections` below the shard count, or a backend refusing new
    /// connections). Consulted only when the preferred shard is missing or
    /// closed. Shared with the detached shard fills.
    shard_create_backoff: Arc<ShardCreateBackoff>,
    /// Shard keys with a detached background create in flight: a request
    /// whose preferred shard is missing or closed borrows a ready sibling and
    /// starts at most one create per key here. Each entry holds one permit of
    /// the pool's small background-create budget.
    shard_fills: Arc<DashMap<String, ()>>,
    /// Exclusive-checkout HTTP/1.1 lanes (issue #5588).
    h1: Arc<Http1Lanes>,
}

impl Default for Http2ConnectionPool {
    fn default() -> Self {
        Self::new(
            PoolConfig::default(),
            crate::config::EnvConfig::default(),
            DnsCache::new(DnsConfig::default()),
            None,
            Arc::new(Vec::new()),
        )
    }
}

impl Http2ConnectionPool {
    pub fn new(
        global_pool_config: PoolConfig,
        global_env_config: crate::config::EnvConfig,
        dns_cache: DnsCache,
        tls_policy: Option<Arc<TlsPolicy>>,
        crls: crate::tls::CrlList,
    ) -> Self {
        Self::new_with_svid_generation(
            global_pool_config,
            global_env_config,
            dns_cache,
            tls_policy,
            crls,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
        )
    }

    pub fn new_with_svid_generation(
        global_pool_config: PoolConfig,
        global_env_config: crate::config::EnvConfig,
        dns_cache: DnsCache,
        tls_policy: Option<Arc<TlsPolicy>>,
        crls: crate::tls::CrlList,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        Self::new_with_svid_generation_and_shared_crls(
            global_pool_config,
            global_env_config,
            dns_cache,
            tls_policy,
            crate::tls::shared_crl_list(crls),
            backend_svid_generation,
        )
    }

    pub fn new_with_svid_generation_and_shared_crls(
        global_pool_config: PoolConfig,
        global_env_config: crate::config::EnvConfig,
        dns_cache: DnsCache,
        tls_policy: Option<Arc<TlsPolicy>>,
        crls: crate::tls::SharedCrlList,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        let cleanup_interval =
            Duration::from_secs(global_env_config.pool_cleanup_interval_seconds.max(1));
        let shards = crate::util::sharding::pool_shard_amount(global_env_config.pool_shard_amount);
        let workload_svid_cert_path = global_env_config.gateway_svid_cert_path.clone();
        let manager = Arc::new(Http2PoolManager {
            global_pool_config: global_pool_config.clone(),
            global_env_config,
            dns_cache,
            tls_policy,
            crls,
            tls_configs: BackendTlsConfigCache::with_shards(shards),
            backend_svid_generation,
            workload_svid_cert_path,
            backend_conn_limit: OnceLock::new(),
        });

        let h1 = Arc::new(Http1Lanes::new(
            global_pool_config.max_idle_per_host,
            shards,
        ));
        spawn_http1_lane_sweeper(&h1, cleanup_interval);
        Self {
            pool: GenericPool::new(manager, global_pool_config, cleanup_interval, shards),
            rr_counters: Arc::new(DashMap::with_shard_amount(shards)),
            shard_create_backoff: Arc::new(ShardCreateBackoff::new(shards)),
            shard_fills: Arc::new(DashMap::with_shard_amount(shards)),
            h1,
        }
    }

    /// Install the gateway-wide `connectionPool.tcp.maxConnections` counter so
    /// this pool's physical H2 connections are admitted against the same
    /// per-destination ceiling as WebSocket, raw-TCP, and the other pooled
    /// transports. Idempotent; later calls are ignored.
    pub fn attach_backend_conn_limit(&self, limiter: SharedBackendConnectionLimiter) {
        let _ = self.pool.manager().backend_conn_limit.set(limiter);
    }

    pub fn pool_size(&self) -> usize {
        self.pool.pool_size()
    }

    /// Drain generation-keyed TLS configs **and** `rr_counters` for a
    /// retired SVID generation.
    ///
    /// Called from the rotation consumer's unconditional retirement loop
    /// (`BackendPoolFamily::drain_tls_config_cache`), including when
    /// `FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS=0`. This `retain` is a
    /// release of already-unreachable entries, not a connection
    /// withdrawal. Live pooled senders stay until idle prune or
    /// `force_drain_*`.
    ///
    /// A cold `rr_counters` insert that captured generation `N` can still
    /// race this sweep (insert after retain, drain window 0). That race is
    /// closed on the cold-insert path by `get_or_seed_rr_counter`: after
    /// inserting, it drops the exact key when the live SVID generation has
    /// already moved on. The `Arc` counter already handed to the in-flight
    /// request is kept.
    pub fn drain_backend_tls_config_cache_svid_generation(&self, generation: u64) {
        self.pool
            .manager()
            .tls_configs
            .drain_svid_generation(generation);
        let matcher = SvidGenerationMatcher::new(generation);
        self.rr_counters.retain(|key, _| !matcher.matches(key));
    }

    pub fn clear_backend_tls_config_cache(&self) {
        self.pool.manager().tls_configs.clear();
    }

    pub fn force_drain_svid_generation(&self, generation: u64) {
        let matcher = SvidGenerationMatcher::new(generation);
        self.pool.invalidate_matching(|key| matcher.matches(key));
        self.rr_counters.retain(|key, _| !matcher.matches(key));
        self.h1.retain_keys(|key| !matcher.matches(key));
    }

    pub fn force_drain_all(&self) {
        self.pool.clear();
        self.rr_counters.clear();
        self.h1.clear();
    }

    pub fn pool_key_for_warmup(proxy: &Proxy) -> String {
        pool_key_owned(proxy, None, &PoolConfig::default())
    }

    /// Unsharded direct-H2 base key using `global` as the `PoolConfig` layer
    /// `for_proxy` / `effective_http2_max_concurrent_streams` resolve against.
    ///
    /// `pool_key_for_warmup` is this with `svid_generation = None` and
    /// `PoolConfig::default()`. Runtime `get_sender` uses the pool manager's
    /// global instead of reconstructing `PoolConfig` a second time.
    pub fn pool_key_with_global(
        proxy: &Proxy,
        svid_generation: Option<u64>,
        global: &PoolConfig,
    ) -> String {
        pool_key_owned(proxy, svid_generation, global)
    }

    /// TLS-config cache key (no host/port). Used by unit tests to prove two
    /// endpoints sharing trust material reuse one `ClientConfig`.
    pub fn tls_config_cache_key_for_warmup(proxy: &Proxy, svid_generation: Option<u64>) -> String {
        backend_tls_config_cache_key(
            &proxy.resolved_tls,
            proxy.resolved_tls.client_cert_path.as_deref(),
            proxy.resolved_tls.client_key_path.as_deref(),
            proxy.resolved_tls.verify_server_cert,
            svid_generation,
        )
    }

    /// Drop `rr_counters` for withdrawn endpoints and TLS configs whose
    /// identity is no longer in `config`. Cold-path only (config publication);
    /// live endpoints and TLS identities are retained.
    pub fn retain_live_from_config(&self, config: &GatewayConfig) {
        let mut live_prefixes = HashSet::new();
        let mut live_tls_keys = HashSet::new();
        let mut prefix_buf = String::with_capacity(64);

        for proxy in &config.proxies {
            write_backend_host_port_prefix(
                &mut prefix_buf,
                &proxy.backend_host,
                proxy.backend_port,
            );
            live_prefixes.insert(prefix_buf.clone());
            let svid = self.pool.manager().svid_generation_for_proxy(proxy);
            live_tls_keys.insert(self.pool.manager().tls_config_cache_key_owned(proxy, svid));
            live_tls_keys.insert(
                self.pool
                    .manager()
                    .h1_tls_config_cache_key_owned(proxy, svid),
            );
        }
        for upstream in &config.upstreams {
            for target in &upstream.targets {
                write_backend_host_port_prefix(&mut prefix_buf, &target.host, target.port);
                live_prefixes.insert(prefix_buf.clone());
            }
        }

        self.rr_counters.retain(|key, _| {
            pool_key_host_port_prefix(key)
                .map(|prefix| live_prefixes.contains(prefix))
                .unwrap_or(true)
        });
        let h1_prefix_live = |key: &str| {
            pool_key_host_port_prefix(key)
                .map(|prefix| live_prefixes.contains(prefix))
                .unwrap_or(true)
        };
        if self.h1.lanes.iter().any(|lane| !h1_prefix_live(lane.key())) {
            self.h1.retain_keys(h1_prefix_live);
        }
        self.pool.manager().tls_configs.retain_keys(&live_tls_keys);
    }

    pub fn insert_rr_counter_for_tests(&self, key: impl Into<String>) {
        self.rr_counters
            .insert(key.into(), Arc::new(AtomicUsize::new(0)));
    }

    /// Production cold-insert path for `rr_counters`, including the
    /// post-insert stale-generation removal. Used by integration tests to
    /// prove insert-before-retire and retire-before-insert without a live
    /// backend handshake.
    pub fn get_or_seed_rr_counter_for_tests(
        &self,
        key: &str,
        captured_svid_generation: Option<u64>,
    ) -> Arc<AtomicUsize> {
        get_or_seed_rr_counter(
            &self.rr_counters,
            key,
            captured_svid_generation,
            &self.pool.manager().backend_svid_generation,
        )
    }

    pub fn rr_counter_len(&self) -> usize {
        self.rr_counters.len()
    }

    /// Background shard creates currently in flight.
    pub fn shard_fills_in_flight(&self) -> usize {
        self.shard_fills.len()
    }

    /// Shard keys currently backed off after a failed or cancelled create.
    pub fn shard_create_backoff_len(&self) -> usize {
        self.shard_create_backoff.backed_off_keys()
    }

    /// Create the missing or closed shard `key` on a detached task while the
    /// current request is served by a ready sibling. Single-flight per key,
    /// and only while the pool's small background-create budget has a free
    /// permit: a fill already in flight, or no free permit, makes this a
    /// no-op and a later borrow tries again. A fill never waits for or holds a
    /// request-path creation permit. The create goes through the pool's
    /// coalesced creation path (so it also joins, or is joined by, an awaited
    /// create of the same key), re-checks the shard's create cooldown before
    /// dialling, and records a failure on that cooldown. Runs only on the
    /// borrow path, never for a warm hit on the preferred shard.
    fn spawn_shard_fill(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
        key: &str,
        ring: ShardRing,
    ) {
        // A create of this key already pending (an awaited request-path create
        // or another fill) will publish the shard anyway: joining it would
        // only hold a background permit that another key's fill could use.
        if self.shard_fills.contains_key(key) || self.pool.has_pending_creation(key) {
            return;
        }
        // Sample the drain epoch now, not when the detached task first runs,
        // so a drain in between fences this create. Then make sure the SVID
        // generation the request captured (and built `key` from) is still
        // current: a rotation advances the generation before it drains, so
        // either this check sees the advance or the drain's epoch bump comes
        // after the sample. Without both, a fill scheduled across a
        // generation drain could publish under the drained generation's key
        // and hold a `maxConnections` slot the current generation needs.
        let drain_epoch = self.pool.drain_epoch();
        if self.pool.manager().svid_generation_for_proxy(proxy) != svid_generation {
            return;
        }
        let Some(permit) = self.pool.try_background_create_permit() else {
            return;
        };
        match self.shard_fills.entry(key.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(_) => return,
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(());
            }
        }
        let fill = ShardFill {
            fills: Arc::clone(&self.shard_fills),
            key: key.to_owned(),
        };
        let pool = Arc::clone(&self.pool);
        let backoff = Arc::clone(&self.shard_create_backoff);
        // Cold path: at most one clone per in-flight fill, not per request.
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let key = fill.key.clone();
            let manager = Arc::clone(pool.manager());
            let create_backoff = Arc::clone(&backoff);
            let filled: Result<Http2Sender, Http2PoolError> = pool
                .create_or_get_existing_owned_in_background(
                    key,
                    permit,
                    drain_epoch,
                    PoolCreateCaller::Request,
                    |_| {},
                    |_| {},
                    // A create of this shard that failed after the fill was
                    // started leaves the sibling serving: no second dial.
                    |key| {
                        if backoff.backed_off(key) {
                            Self::ready_sibling(&pool, key, ring)
                        } else {
                            None
                        }
                    },
                    |key, _attempt| async move {
                        let mut guard = ShardCreateGuard {
                            backoff: &create_backoff,
                            key: Some(key),
                        };
                        let created = manager.create_connection(&proxy, svid_generation).await;
                        if created.is_ok() {
                            guard.key = None;
                        }
                        created
                    },
                )
                .await;
            if let Err(error) = filled {
                debug!("http2_pool: background shard create failed: {}", error);
            }
            drop(fill);
        });
    }

    /// A ready shard other than the ring's preferred one.
    fn ready_sibling(
        pool: &GenericPool<Http2PoolManager>,
        key: &str,
        ring: ShardRing,
    ) -> Option<Http2Sender> {
        let ShardRing {
            base_len,
            start,
            shards,
        } = ring;
        // Cold creator recheck only. Reuse the thread-local key buffer rather
        // than allocating one key per sibling, and never alias the borrowed
        // sender into the failed shard's cache entry.
        HTTP2_POOL_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            buf.push_str(&key[..base_len]);
            for offset in 1..shards {
                write_http2_shard_key_inplace(&mut buf, base_len, (start + offset) % shards);
                // Skip a sibling allowing no new streams, as the probe does:
                // the request would queue inside h2.
                if let Some(mut sender) = pool.cached(&buf)
                    && matches!(
                        futures_util::FutureExt::now_or_never(sender.ready()),
                        Some(Ok(()))
                    )
                    && sender.peer_max_concurrent_streams() != 0
                {
                    return Some(sender);
                }
            }
            None
        })
    }

    fn round_robin_start(
        &self,
        base_key: &str,
        svid_generation: Option<u64>,
        shard_count: usize,
    ) -> usize {
        let rr = get_or_seed_rr_counter(
            &self.rr_counters,
            base_key,
            svid_generation,
            &self.pool.manager().backend_svid_generation,
        );
        rr.fetch_add(1, Ordering::Relaxed) % shard_count
    }

    /// One synchronous sweep of the shard ring from `start`. `now_or_never`
    /// never awaits, so there is no per-shard stall.
    ///
    /// An open hyper HTTP/2 sender always reports ready, however many streams
    /// it carries, so "the first ready shard" alone would keep every request
    /// on the first connection ever opened (the startup capability probe's)
    /// and the pool would never reach `http2_connections_per_host`: one
    /// connection task here, and one on the backend, would then carry every
    /// stream. With `widen`, a missing or closed `start` shard (not on a
    /// create cooldown) is swept past: a ready sibling is returned as
    /// [`ShardProbe::Borrowed`] so the caller fills the shard in the
    /// background, and only a ring with no usable shard falls through to the
    /// awaited create.
    fn probe_shards(
        &self,
        key_buf: &mut String,
        base_len: usize,
        start: usize,
        shard_count: usize,
        widen: bool,
        affinity_open_streams: Option<usize>,
    ) -> ShardProbe {
        #[cfg(feature = "bench-pool-profile")]
        let mut saw_busy = false;
        let mut fill_start = false;
        for offset in 0..shard_count {
            let shard = (start + offset) % shard_count;
            Self::write_shard_key_inplace(key_buf, base_len, shard);

            crate::profile_pool_event!(Probe);
            let cached = crate::profile_pool_sync!(Probe, self.pool.cached(key_buf));
            if let Some(mut sender) = cached {
                match crate::profile_pool_ready!(futures_util::FutureExt::now_or_never(
                    sender.ready()
                )) {
                    Some(Ok(())) => {
                        let peer_max = sender.peer_max_concurrent_streams();
                        // A backend allowing no new streams (a draining
                        // `SETTINGS_MAX_CONCURRENT_STREAMS` of 0) would queue
                        // the request inside h2: skip it like a busy shard,
                        // so a sibling serves the request and nothing pins
                        // to it.
                        if peer_max == 0 {
                            #[cfg(feature = "bench-pool-profile")]
                            {
                                saw_busy = true;
                            }
                            continue;
                        }
                        // The frontend connection already has more open
                        // streams than this backend allows it to pin.
                        if offset == 0
                            && affinity_open_streams.is_some_and(|open_streams| {
                                open_streams
                                    > crate::proxy::frontend_affinity::affinity_stream_limit(
                                        peer_max,
                                    )
                            })
                        {
                            return ShardProbe::OverPeerLimit;
                        }
                        crate::profile_pool_event!(WarmHit);
                        return if fill_start {
                            ShardProbe::Borrowed(sender)
                        } else {
                            ShardProbe::Ready(sender)
                        };
                    }
                    Some(Err(_)) => {
                        self.pool.invalidate(key_buf);
                        // A closed preferred shard is refilled, as a missing
                        // one is below.
                        if offset == 0 && widen {
                            fill_start = !self.shard_create_backoff.backed_off(key_buf);
                        }
                    }
                    // Not ready yet. Skip — phase 2's coalesced create checks
                    // `cached()` first; the existing sender is still healthy
                    // (`!is_closed()`), so the create closure never runs and
                    // the pool does NOT grow beyond the shard ring.
                    None => {
                        #[cfg(feature = "bench-pool-profile")]
                        {
                            saw_busy = true;
                        }
                    }
                }
            } else if offset == 0 && widen {
                // The preferred shard does not exist yet. A shard whose create
                // failed recently is borrowed around without a new create.
                fill_start = !self.shard_create_backoff.backed_off(key_buf);
            }
        }

        #[cfg(feature = "bench-pool-profile")]
        crate::pool_profile::event(if saw_busy {
            crate::pool_profile::Event::BusyFallback
        } else {
            crate::pool_profile::Event::MissFallback
        });
        ShardProbe::Miss
    }

    pub fn contains_rr_counter(&self, key: &str) -> bool {
        self.rr_counters.contains_key(key)
    }

    pub fn backend_tls_config_cache(&self) -> &BackendTlsConfigCache {
        &self.pool.manager().tls_configs
    }

    pub fn write_shard_key(buf: &mut String, base_key: &str, shard: usize) {
        buf.clear();
        buf.push_str(base_key);
        buf.push('#');
        if shard < 10 {
            buf.push((b'0' + shard as u8) as char);
        } else {
            use std::fmt::Write;
            let _ = write!(buf, "{shard}");
        }
    }

    fn write_shard_key_inplace(buf: &mut String, base_len: usize, shard: usize) {
        write_http2_shard_key_inplace(buf, base_len, shard);
    }

    fn with_pool_key<R>(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
        f: impl FnOnce(&mut String) -> R,
    ) -> R {
        let manager = self.pool.manager();
        with_http2_pool_key(
            proxy,
            &manager.global_pool_config,
            manager.effective_client_cert_path(proxy),
            manager.effective_client_key_path(proxy),
            svid_generation,
            f,
        )
    }

    pub async fn get_sender(&self, proxy: &Proxy) -> Result<Http2Sender, Http2PoolError> {
        let future = self.get_sender_unprofiled(proxy, PoolCreateCaller::Request);
        #[cfg(feature = "bench-pool-profile")]
        let future = crate::pool_profile::acquisition(
            crate::pool_profile::Family::H2,
            crate::pool_profile::Purpose::Request,
            future,
        );
        future.await.map(|(sender, _)| sender)
    }

    /// Same acquisition behavior with a fixed diagnostic purpose for the
    /// capability probe. The probe's create carries its capped connect budget,
    /// so a request that joins it re-dials on failure (issue #6032).
    ///
    /// The returned connection is proof that the backend serves HTTP/2 now: a
    /// pooled one the backend is draining (`GOAWAY`) is dropped and the next is
    /// tried, so the verdict never rests on a connection that can take no new
    /// request.
    pub async fn get_sender_for_capability_probe(
        &self,
        proxy: &Proxy,
    ) -> Result<Http2Sender, Http2PoolError> {
        let future = self.get_live_sender_for_capability_probe(proxy);
        #[cfg(feature = "bench-pool-profile")]
        let future = crate::pool_profile::acquisition(
            crate::pool_profile::Family::H2,
            crate::pool_profile::Purpose::Capability,
            future,
        );
        future.await
    }

    async fn get_live_sender_for_capability_probe(
        &self,
        proxy: &Proxy,
    ) -> Result<Http2Sender, Http2PoolError> {
        let pool_config = self.pool.manager().global_pool_config.for_proxy(proxy);
        // A draining connection leaves the pool once it is checked, so each
        // round looks at another shard and one more round always dials.
        for _ in 0..pool_config.http2_connections_per_host.max(1) {
            let (mut sender, origin) = self
                .get_sender_unprofiled(proxy, PoolCreateCaller::CapabilityProbe)
                .await?;
            if origin == SenderOrigin::Dialed
                || pooled_h2_connection_accepts_streams(
                    &mut sender.inner,
                    DirectH2RequestBody::Empty,
                )
                .await
            {
                return Ok(sender);
            }
        }
        self.get_sender_unprofiled(proxy, PoolCreateCaller::CapabilityProbe)
            .await
            .map(|(sender, _)| sender)
    }

    async fn get_sender_unprofiled(
        &self,
        proxy: &Proxy,
        caller: PoolCreateCaller,
    ) -> Result<(Http2Sender, SenderOrigin), Http2PoolError> {
        // Every connection here is TLS. A refused destination fails before the
        // pool lookup and the bounded TLS build queue; `get_tls_config` keeps
        // the builder's own check as a backstop.
        crate::tls::backend::refuse_backend_tls_if_refused(&proxy.resolved_tls)
            .map_err(backend_tls_config_error)?;
        let pool_config = self.pool.manager().global_pool_config.for_proxy(proxy);
        let shard_count = pool_config.http2_connections_per_host.max(1);
        // A capability probe only has to prove the target speaks h2: it takes
        // whichever shard is ready and never widens the pool.
        let widen = caller == PoolCreateCaller::Request;

        // Phase 1 (synchronous): build the pool key in the thread-local
        // buffer, pick the preferred shard, and probe the ring from it for an
        // immediately-ready sender. On a cache hit we return early without
        // ever cloning the key. On a miss we clone the buffer once into
        // `selected_key` so the await below has an owned String to hand to
        // the coalesced create.
        //
        // The closure body is synchronous — `now_or_never(sender.ready())`
        // polls once without yielding, and DashMap lookups never await — so
        // the `RefCell::borrow_mut()` lifetime stays inside this block.
        //
        // The drain epoch is sampled BEFORE the SVID generation is read: a
        // rotation advances the generation before it drains, so a generation
        // read here is either current when the drain runs or the drain's
        // epoch bump comes after this sample and fences the create below.
        let drain_epoch = self.pool.drain_epoch();
        let svid_generation = self.pool.manager().svid_generation_for_proxy(proxy);
        let phase1 = crate::profile_pool_sync!(Phase1, {
            self.with_pool_key(proxy, svid_generation, |key_buf| -> Phase1 {
                let base_len = key_buf.len();

                // The preferred shard. An HTTP/2 frontend connection under its
                // affinity bound keeps its streams on its own shard
                // (`frontend_affinity`), as the gRPC pool does; one over it,
                // and every other request, takes the per-host round-robin
                // shard. On FIRST access the round-robin counter is seeded
                // with a thread-local PRNG offset so a burst of concurrent
                // requests on a cold pool does not land all on shard 0 before
                // the atomic counter wraps around. `AtomicUsize::fetch_add(1,
                // Relaxed)` is wait-free after the seed.
                let (mut start, mut affinity_open_streams) = crate::profile_pool_sync!(Rr, {
                    use crate::proxy::frontend_affinity::{ShardStart, shard_start};
                    match shard_start(shard_count) {
                        ShardStart::Affinity {
                            shard,
                            open_streams,
                        } => (shard, Some(open_streams)),
                        ShardStart::Spill | ShardStart::Unscoped => (
                            self.round_robin_start(
                                &key_buf[..base_len],
                                svid_generation,
                                shard_count,
                            ),
                            None,
                        ),
                    }
                });

                loop {
                    match self.probe_shards(
                        key_buf,
                        base_len,
                        start,
                        shard_count,
                        widen,
                        affinity_open_streams,
                    ) {
                        ShardProbe::Ready(sender) => return Phase1::Hit(sender),
                        // The preferred shard is missing or closed: the ready
                        // sibling serves the request at once and the shard is
                        // created in the background, so the pool widens
                        // without a request waiting on a dial.
                        ShardProbe::Borrowed(sender) => {
                            Self::write_shard_key_inplace(key_buf, base_len, start);
                            let ring = ShardRing {
                                base_len,
                                start,
                                shards: shard_count,
                            };
                            self.spawn_shard_fill(proxy, svid_generation, key_buf, ring);
                            return Phase1::Hit(sender);
                        }
                        // The connection's own shard is ready, but the
                        // connection already has as many open streams as that
                        // backend allows: spill this request round-robin.
                        ShardProbe::OverPeerLimit => {
                            start = crate::profile_pool_sync!(Rr, {
                                self.round_robin_start(
                                    &key_buf[..base_len],
                                    svid_generation,
                                    shard_count,
                                )
                            });
                            affinity_open_streams = None;
                        }
                        ShardProbe::Miss => break,
                    }
                }

                Self::write_shard_key_inplace(key_buf, base_len, start);
                // Clone the selected key for the asynchronous fallback. Cold
                // pending-registration and creation paths can allocate further keys.
                Phase1::Miss {
                    selected_key: key_buf.clone(),
                    base_len,
                    start,
                }
            })
        });

        let (selected_key, base_len, start) = match phase1 {
            Phase1::Hit(sender) => {
                crate::plugins::otel_tracing::note_backend_connection_reused();
                return Ok((sender, SenderOrigin::Pooled));
            }
            Phase1::Miss {
                selected_key,
                base_len,
                start,
            } => (selected_key, base_len, start),
        };

        crate::profile_pool_event!(Fallback);
        let manager = Arc::clone(self.pool.manager());
        let acquired = crate::profile_pool_future!(FallbackPoll, {
            self.pool.create_or_get_existing_owned_with_recovery(
                selected_key,
                drain_epoch,
                caller,
                |_| {},
                |_| {},
                // A create of this shard that failed moments ago leaves a
                // sibling serving when one has become ready since: no redial.
                |key| {
                    if widen && self.shard_create_backoff.backed_off(key) {
                        let ring = ShardRing {
                            base_len,
                            start,
                            shards: shard_count,
                        };
                        Self::ready_sibling(&self.pool, key, ring)
                    } else {
                        None
                    }
                },
                |key, _attempt| async move {
                    let mut guard = ShardCreateGuard {
                        backoff: &self.shard_create_backoff,
                        key: widen.then_some(key),
                    };
                    // Only the creator runs this closure, so the connection
                    // this attempt waits on is one it set up (issue #5864).
                    let setup_started =
                        crate::plugins::otel_tracing::backend_connection_setup_clock();
                    let created = manager.create_connection(proxy, svid_generation).await;
                    if created.is_ok() {
                        guard.key = None;
                        crate::plugins::otel_tracing::note_backend_connection_established_since(
                            setup_started,
                        );
                    }
                    created
                },
            )
        });
        match acquired {
            Ok(sender) => Ok((sender, SenderOrigin::Dialed)),
            // Only a `maxConnections` refusal (the creator's, or a coalesced
            // waiter's rebuilt from `SharedPoolCreateKind::MaxConnections`)
            // reuses an already-established shard, so a cap below the shard
            // count converges on `cap` connections. Any other create failure
            // (TLS, ALPN `http/1.1`, refused connect, ...) surfaces, rather
            // than being masked by a still-open sibling for as long as one
            // lives — which would also answer a capability probe `Ok` for a
            // target whose new connections fail (issue #7181).
            Err(err @ Http2PoolError::MaxConnectionsExceeded { .. }) => {
                // Phase 2 (synchronous re-borrow): rebuild the pool key in
                // the same thread-local buffer and probe alternative shards.
                // The proxy outlives this future and is read-only, so the
                // build is identical to phase 1's prelude.
                crate::profile_pool_event!(Recovery);
                let recovered = self.with_pool_key(proxy, svid_generation, |key_buf| {
                    debug_assert_eq!(key_buf.len(), base_len);
                    for offset in 1..shard_count {
                        let shard = (start + offset) % shard_count;
                        Self::write_shard_key_inplace(key_buf, base_len, shard);
                        crate::profile_pool_event!(Probe);
                        if let Some(sender) =
                            crate::profile_pool_sync!(Probe, self.pool.cached(key_buf))
                        {
                            crate::profile_pool_event!(Recovered);
                            return Some(sender);
                        }
                    }
                    None
                });
                match recovered {
                    Some(sender) => Ok((sender, SenderOrigin::Pooled)),
                    None => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }
}

// ── Direct HTTP/1.1 lanes (issue #5588) ─────────────────────────────────────
//
// HTTP/1.1 backends that the gateway would otherwise reach through reqwest are
// dispatched on hyper's `client::conn::http1` directly. HTTP/1.1 carries one
// exchange per connection at a time, so unlike the multiplexed H2 senders above
// a connection is checked OUT exclusively and checked back IN only once its
// exchange finished cleanly: after a buffered collect, or from a streaming
// body's clean end-of-stream through [`Http1StreamingLease`]. Anything else
// drops the sender, which retires the connection.
//
// The lanes live inside `Http2ConnectionPool` so they share its DNS cache,
// backend TLS configuration cache, SVID rotation, `maxConnections` admission,
// and the reload/drain hooks.

/// hyper HTTP/1.1 sender for the direct pool.
pub type Http1Sender = http1::SendRequest<DirectH1RequestBody>;

thread_local! {
    /// Per-thread buffer for direct-H1 lane keys (same zero-allocation
    /// strategy as `HTTP2_POOL_KEY_BUF`). Never borrowed across an `await`.
    static HTTP1_POOL_KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(128));
}

type BackendSocket = Option<Arc<crate::proxy::backend_send_queue::BackendSocketHandle>>;

struct IdleH1 {
    sender: Http1Sender,
    socket: BackendSocket,
    idle_since: std::time::Instant,
    idle_timeout: Duration,
}

impl IdleH1 {
    fn expired(&self, now: std::time::Instant) -> bool {
        !self.idle_timeout.is_zero() && now.duration_since(self.idle_since) >= self.idle_timeout
    }
}

/// Idle connections for one lane key.
///
/// Oldest first: checkout takes the newest (LIFO), so the connections a burst
/// left behind sit at the bottom unused and close once idle for the idle
/// timeout, instead of being kept warm by round-robin reuse (issue #6793). The
/// vector keeps its capacity across reuse, so a warm lane allocates nothing
/// per request. Checkout and check-in hold the lock for one push or pop; the
/// sweep holds it for one in-place scan of at most `max_idle` entries and
/// retirement for one take. Connections are always dropped outside it.
struct Http1Lane {
    idle: std::sync::Mutex<Vec<IdleH1>>,
    max_idle: usize,
    counters: Arc<Http1PoolCounters>,
    /// Set, under the lane lock, when a drain withdraws this lane, which it
    /// also removes from the map: a retired lane is never used again. A
    /// check-in reads it under the same lock, so a connection checked in
    /// during or after a drain either lands before the drain takes the idle
    /// set (and is retired with it) or is refused, however long ago its
    /// checkout found the lane. An exchange that outlived the drain therefore
    /// cannot repopulate the pool with a connection it meant to retire. Per
    /// lane, so a reload or SVID rotation that withdraws one backend does not
    /// discard every other backend's in-flight connections.
    ///
    /// Also set from birth on the lane handed to a checkout that straddled a
    /// drain before its lane existed (see [`Http1Lanes::lane_for_key`]): that
    /// lane never enters the map and refuses its one check-in.
    retired: AtomicBool,
}

impl Http1Lane {
    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<IdleH1>> {
        // Nothing that holds this lock can panic (a push, pop, length read,
        // take or in-place extraction of plain values), so a poisoned guard
        // still protects a consistent vector.
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn retire(&self) {
        let retired = {
            let mut idle = self.idle();
            self.retired.store(true, Ordering::Release);
            std::mem::take(&mut *idle)
        };
        self.counters
            .evicted_retired
            .fetch_add(retired.len() as u64, Ordering::Relaxed);
        drop(retired);
    }

    /// Pool `entry` unless the lane is retired or already holds its ceiling;
    /// a refused entry is handed back and the caller drops the connection.
    fn push_idle(&self, entry: IdleH1) -> Result<(), (IdleH1, Refused)> {
        let mut idle = self.idle();
        if self.retired.load(Ordering::Acquire) {
            return Err((entry, Refused::Retired));
        }
        if idle.len() >= self.max_idle {
            return Err((entry, Refused::Full));
        }
        idle.push(entry);
        Ok(())
    }

    /// The most recently pooled connection.
    fn pop_idle(&self) -> Option<IdleH1> {
        self.idle().pop()
    }

    fn idle_len(&self) -> usize {
        self.idle().len()
    }

    /// Remove closed and expired entries in place, keeping the rest in order
    /// and the vector's capacity, and hand them back so they drop outside the
    /// lock.
    fn take_stale(&self, now: std::time::Instant) -> Vec<IdleH1> {
        self.idle()
            .extract_if(.., |entry| entry.sender.is_closed() || entry.expired(now))
            .collect()
    }
}

/// Why a lane refused a check-in.
enum Refused {
    /// A drain retired the lane while the connection was checked out.
    Retired,
    /// The lane already holds `max_idle` connections.
    Full,
}

/// Lifetime counters of one direct HTTP/1.1 pool, shared by its lanes
/// (issue #6793).
#[derive(Default)]
pub(crate) struct Http1PoolCounters {
    opened: AtomicU64,
    reused: AtomicU64,
    evicted_ceiling: AtomicU64,
    evicted_expired: AtomicU64,
    evicted_closed: AtomicU64,
    evicted_retired: AtomicU64,
}

impl Http1PoolCounters {
    fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Count an idle connection the pool discards: closed by the backend (or
    /// no longer ready), or idle past its timeout.
    fn count_discarded(&self, idle: &IdleH1, now: std::time::Instant) {
        if idle.sender.is_closed() || !idle.sender.is_ready() {
            Self::count(&self.evicted_closed);
        } else if idle.expired(now) {
            Self::count(&self.evicted_expired);
        }
    }
}

/// One scrape of the direct HTTP/1.1 pool (issue #6793).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Http1PoolStats {
    /// Idle connections across every lane at scrape time.
    pub idle_connections: usize,
    /// Connections dialed: on an empty idle set, or fresh to replay an idle
    /// keep-alive race.
    pub connections_opened: u64,
    /// Checkouts served from the idle set, counted before the request is sent.
    pub connections_reused: u64,
    /// Connections dropped at check-in because their lane held its ceiling.
    pub evicted_ceiling: u64,
    /// Idle connections closed after `idle_timeout`.
    pub evicted_expired: u64,
    /// Idle connections discarded because the backend closed them.
    pub evicted_closed: u64,
    /// Idle connections closed because a reload, certificate rotation or pool
    /// clear withdrew their backend.
    pub evicted_retired: u64,
}

pub(crate) struct Http1Lanes {
    lanes: DashMap<String, Arc<Http1Lane>>,
    max_idle_per_host: usize,
    counters: Arc<Http1PoolCounters>,
    /// Bumped by every pass that retires lanes ([`Self::clear`],
    /// [`Self::retain_keys`]) before it retires one. A checkout samples it
    /// before it reads the SVID generation its lane key carries, and a lane
    /// enters the map only while the value is unchanged (see
    /// [`Self::lane_for_key`]). Written only by those passes, so the sample is
    /// a shared read.
    drain_epoch: AtomicU64,
}

impl Http1Lanes {
    fn new(max_idle_per_host: usize, shards: usize) -> Self {
        Self {
            lanes: DashMap::with_shard_amount(shards),
            max_idle_per_host: max_idle_per_host.max(1),
            counters: Arc::new(Http1PoolCounters::default()),
            drain_epoch: AtomicU64::new(0),
        }
    }

    /// The current drain epoch. A checkout samples this FIRST, before it
    /// reads the SVID generation its lane key carries: a drain runs after
    /// what it retires has advanced and bumps the epoch before it retires a
    /// lane, so a generation read after the sample is either current or the
    /// drain's bump comes after the sample. One shared atomic load.
    fn drain_epoch(&self) -> u64 {
        self.drain_epoch.load(Ordering::Acquire)
    }

    /// The lane for `key`, for a checkout whose [`Self::drain_epoch`] sample,
    /// taken before it read the SVID generation in `key`, is `drain_epoch`.
    ///
    /// A lane already in the map is returned as it is. A drain retires the
    /// lanes it withdraws under their own lock, so a connection checked in to
    /// one is refused however its checkout raced the drain; and no lane a
    /// drain withdrew can be found here afterwards, because only a checkout
    /// that sampled after that drain can have put one back.
    ///
    /// A lane that is not in the map is inserted only if no drain has run
    /// since the sample. Otherwise this checkout straddled a drain: the drain
    /// retired the lanes that existed, and a lane inserted now would pool
    /// this checkout's connection under a key the drain may just have
    /// withdrawn (an SVID generation no later checkout asks for). It gets a
    /// lane that is retired from birth and never enters the map, so its
    /// connection serves this one request and is closed at check-in. The
    /// epoch is read under the map's shard lock, which a drain's removal pass
    /// takes after its bump: an insert that still saw the old epoch is seen,
    /// and retired, by that pass.
    fn lane_for_key(&self, key: &str, drain_epoch: u64) -> Arc<Http1Lane> {
        if let Some(lane) = self.lanes.get(key) {
            return Arc::clone(&lane);
        }
        match self.lanes.entry(key.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => Arc::clone(occupied.get()),
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                let fenced = self.drain_epoch.load(Ordering::Acquire) != drain_epoch;
                let lane = Arc::new(Http1Lane {
                    idle: std::sync::Mutex::new(Vec::new()),
                    max_idle: self.max_idle_per_host,
                    counters: Arc::clone(&self.counters),
                    retired: AtomicBool::new(fenced),
                });
                if !fenced {
                    vacant.insert(Arc::clone(&lane));
                }
                lane
            }
        }
    }

    /// Pool a connection whose exchange completed. A sender that is not ready
    /// yet is NOT pooled: an early backend response (a 401/413 before the
    /// upload finished) leaves hyper still writing the request body, and a
    /// request that checked it out would block behind someone else's upload.
    /// Such a connection waits off the request path and is pooled only once
    /// hyper reports it idle — the same rule as the Unix-socket pool's
    /// `checkin_h1_when_idle`.
    fn checkin(checkout: Http1Checkout) {
        if checkout.sender.is_closed() {
            return;
        }
        if checkout.sender.is_ready() {
            Self::push_idle(checkout);
            return;
        }
        // No point waiting for a lane a drain already retired; `push_idle`
        // checks again under the lane lock once the wait ends.
        if checkout.lane.retired.load(Ordering::Acquire) {
            return;
        }
        let mut checkout = checkout;
        tokio::spawn(async move {
            if checkout.sender.ready().await.is_ok() {
                Self::push_idle(checkout);
            }
        });
    }

    fn push_idle(checkout: Http1Checkout) {
        let Http1Checkout {
            lane,
            sender,
            socket,
            idle_timeout,
            ..
        } = checkout;
        // A refused entry is handed back and drops here, outside the lane
        // lock. A retired lane's refusal is not an idle eviction: the
        // connection was never idle in it.
        let pushed = lane.push_idle(IdleH1 {
            sender,
            socket,
            idle_since: std::time::Instant::now(),
            idle_timeout,
        });
        if let Err((_, Refused::Full)) = pushed {
            Http1PoolCounters::count(&lane.counters.evicted_ceiling);
        }
    }

    /// Retire every lane. The epoch bump comes BEFORE the removal pass (see
    /// [`Self::lane_for_key`]). Cold path.
    fn clear(&self) {
        self.drain_epoch.fetch_add(1, Ordering::AcqRel);
        self.lanes.retain(|_, lane| {
            lane.retire();
            false
        });
    }

    /// Retire the lanes whose key `keep` rejects. Checkouts already under way
    /// are fenced as in [`Self::clear`], for every key that has no lane yet:
    /// a selective pass is rare, and a checkout it fences needlessly only
    /// loses the reuse of one connection. Cold path.
    ///
    /// Two callers: a generation drain, which the fence makes complete, and
    /// the config-publication prune of withdrawn backends
    /// (`retain_live_from_config`). The prune gets the same fence for a
    /// checkout that straddles it, but no more than that: a request still
    /// running on the previous config can start a checkout afterwards and
    /// open a withdrawn backend's lane, which the idle sweep closes, as
    /// before.
    fn retain_keys(&self, mut keep: impl FnMut(&str) -> bool) {
        self.drain_epoch.fetch_add(1, Ordering::AcqRel);
        self.lanes.retain(|key, lane| {
            let kept = keep(key);
            if !kept {
                lane.retire();
            }
            kept
        });
    }

    /// Drop expired and closed idle connections, and forget empty lanes that
    /// no checkout still references.
    fn sweep(&self) {
        let now = std::time::Instant::now();
        self.lanes.retain(|_, lane| {
            for stale in lane.take_stale(now) {
                lane.counters.count_discarded(&stale, now);
            }
            lane.idle_len() > 0 || Arc::strong_count(lane) > 1
        });
    }

    fn idle_connections(&self) -> usize {
        self.lanes.iter().map(|lane| lane.idle_len()).sum()
    }

    fn stats(&self) -> Http1PoolStats {
        let counters = &self.counters;
        Http1PoolStats {
            idle_connections: self.idle_connections(),
            connections_opened: counters.opened.load(Ordering::Relaxed),
            connections_reused: counters.reused.load(Ordering::Relaxed),
            evicted_ceiling: counters.evicted_ceiling.load(Ordering::Relaxed),
            evicted_expired: counters.evicted_expired.load(Ordering::Relaxed),
            evicted_closed: counters.evicted_closed.load(Ordering::Relaxed),
            evicted_retired: counters.evicted_retired.load(Ordering::Relaxed),
        }
    }
}

/// One exclusively checked-out direct-H1 connection.
pub struct Http1Checkout {
    lane: Arc<Http1Lane>,
    pub sender: Http1Sender,
    socket: BackendSocket,
    reused: bool,
    idle_timeout: Duration,
}

impl Http1Checkout {
    /// `true` when this connection came from the idle set rather than a fresh
    /// dial; a pre-wire send failure on it is an idle keep-alive race worth
    /// replaying once on a fresh connection.
    #[inline]
    pub fn reused(&self) -> bool {
        self.reused
    }

    /// The send-queue handle for the upload pump's post-EOS drain bound (issue
    /// #4411). It observes the transport-owned socket through a liveness cell
    /// (issue #5963), holds no descriptor of its own, and samples `None` once
    /// hyper drops the connection. Unlike the multiplexed H2 transports, an
    /// exclusive HTTP/1.1 connection's send queue belongs to exactly one
    /// request. `None` where the platform has no send-queue probe.
    pub fn backend_socket(&self) -> BackendSocket {
        self.socket.clone()
    }

    /// Return a connection whose exchange completed cleanly to the idle set.
    pub fn checkin(self) {
        Http1Lanes::checkin(self);
    }

    /// EOF-anchored lease for a streaming response body: the connection is
    /// checked in only from [`PooledBackendLease::release_on_clean_eof`];
    /// every other terminal drops it.
    pub fn into_streaming_lease(self) -> Box<dyn crate::proxy::body::PooledBackendLease> {
        Box::new(Http1StreamingLease(Some(self)))
    }
}

struct Http1StreamingLease(Option<Http1Checkout>);

impl crate::proxy::body::PooledBackendLease for Http1StreamingLease {
    fn release_on_clean_eof(mut self: Box<Self>) {
        if let Some(checkout) = self.0.take() {
            checkout.checkin();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_http1_pool_key(
    buf: &mut String,
    proxy: &Proxy,
    tls: bool,
    enable_tcp_keepalive: bool,
    tcp_keepalive_seconds: u64,
    client_cert_path: Option<&str>,
    client_key_path: Option<&str>,
    svid_generation: Option<u64>,
) {
    use std::fmt::Write;
    buf.clear();
    append_pool_key_component(buf, &proxy.backend_host);
    let _ = write!(buf, "|{}|h1|{}|", proxy.backend_port, tls as u8);
    append_optional_pool_key_component(buf, proxy.dns_override.as_deref());
    buf.push('|');
    append_optional_pool_key_component(buf, proxy.upstream_subset.as_deref());
    let _ = write!(
        buf,
        "|ka={}:{}",
        enable_tcp_keepalive as u8, tcp_keepalive_seconds
    );
    // A per-port keepalive override changes the dialed socket, so two routes
    // that differ only there must not share connections.
    if let Some(ka) = proxy
        .dispatch_port_overrides
        .as_ref()
        .and_then(|m| m.get(&proxy.backend_port))
        .and_then(|o| o.tcp_keepalive.as_ref())
    {
        let _ = write!(
            buf,
            ":{:?}:{:?}:{:?}",
            ka.time_seconds, ka.interval_seconds, ka.probes
        );
    }
    buf.push('|');
    if tls {
        append_backend_tls_pool_key_fields(
            buf,
            &proxy.resolved_tls,
            client_cert_path,
            client_key_path,
            proxy.resolved_tls.verify_server_cert,
            svid_generation,
        );
    }
}

/// Spawn the hyper HTTP/1.1 connection driver for an established transport.
async fn http1_handshake<T>(
    io: T,
    conn_slot: Option<crate::backend_conn_limit::SharedBackendConnectionGuard>,
) -> Result<Http1Sender, Http2PoolError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = http1::Builder::new()
        .handshake::<_, DirectH1RequestBody>(TokioIo::new(io))
        .await
        .map_err(|e| Http2PoolError::BackendUnavailable {
            message: format!("HTTP/1.1 handshake failed: {}", e),
            source: Some(BackendUnavailableSource::Hyper(e)),
        })?;
    tokio::spawn(async move {
        // The DestinationRule `maxConnections` slot lives exactly as long as
        // the physical connection, idle residence included.
        let _conn_slot = conn_slot;
        if let Err(e) = conn.await {
            debug!("http1 direct pool: connection closed: {}", e);
        }
    });
    Ok(sender)
}

fn spawn_http1_lane_sweeper(lanes: &Arc<Http1Lanes>, interval: Duration) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(lanes);
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let Some(lanes) = weak.upgrade() else { break };
            lanes.sweep();
        }
    });
}

impl Http2PoolManager {
    fn h1_tls_config_cache_key_owned(&self, proxy: &Proxy, svid_generation: Option<u64>) -> String {
        let mut key = self.tls_config_cache_key_owned(proxy, svid_generation);
        key.push_str("|alpn=h1");
        key
    }

    async fn get_h1_tls_config(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
    ) -> Result<Arc<rustls::ClientConfig>, Http2PoolError> {
        let cache_key = self.h1_tls_config_cache_key_owned(proxy, svid_generation);
        self.tls_configs
            .get_or_build(cache_key, || {
                let inputs = OwnedBackendTlsConfigInputs::for_pool(
                    proxy,
                    self.tls_policy.as_ref(),
                    &self.global_env_config,
                    &self.crls,
                );
                move || -> Result<rustls::ClientConfig, TlsError> {
                    let mut tls_config = inputs.builder().build_rustls()?;
                    // HTTP/1.1 only: the backend must not ALPN-select h2 on a
                    // connection this pool will speak HTTP/1.1 on.
                    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
                    Ok(tls_config)
                }
            })
            .await
            .map_err(backend_tls_config_error)
    }

    async fn create_h1_connection(
        &self,
        proxy: &Proxy,
        tls: bool,
        svid_generation: Option<u64>,
        connect_timeout: Duration,
    ) -> Result<(Http1Sender, BackendSocket), Http2PoolError> {
        let host = &proxy.backend_host;
        let port = proxy.backend_port;

        let dns_started = crate::plugins::otel_tracing::backend_attempt_clock();
        let candidates = self
            .dns_cache
            .resolve_candidates(
                host,
                proxy.dns_override.as_deref(),
                proxy.dns_cache_ttl_seconds,
            )
            .await
            .map_err(|e| Http2PoolError::BackendUnavailable {
                message: format!("DNS resolution failed for {}: {}", host, e),
                source: Some(BackendUnavailableSource::from_dns_error(&e)),
            })?;
        crate::plugins::otel_tracing::note_backend_dns_resolution_since(dns_started);

        let enable_keepalive = proxy
            .pool_enable_http_keep_alive
            .unwrap_or(self.global_pool_config.enable_http_keep_alive);
        let keepalive_seconds = proxy
            .pool_tcp_keepalive_seconds
            .unwrap_or(self.global_pool_config.tcp_keepalive_seconds);
        let tls_parts = if tls {
            let tls_config = self.get_h1_tls_config(proxy, svid_generation).await?;
            let server_name =
                crate::tls::backend::backend_tls_server_name_owned(&proxy.resolved_tls, host)
                    .map_err(|e| Http2PoolError::BackendUnavailable {
                        message: format!("Invalid server name: {}", e),
                        source: Some(BackendUnavailableSource::InvalidDnsName),
                    })?;
            Some((tokio_rustls::TlsConnector::from(tls_config), server_name))
        } else {
            None
        };
        let keepalive_override = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|m| m.get(&port))
            .and_then(|o| o.tcp_keepalive.as_ref());
        let conn_admission = PooledConnectionAdmission::resolve(
            self.backend_conn_limit.get().map(|limiter| &**limiter),
            proxy,
            host,
            port,
        );
        let conn_slot = match conn_admission {
            Some(admission) => match admission.acquire() {
                Ok(slot) => Some(slot),
                Err(limit) => {
                    return Err(Http2PoolError::MaxConnectionsExceeded {
                        message: format!(
                            "direct HTTP/1.1 pool: {limit} for backend {}:{}",
                            admission.host(),
                            admission.policy_port()
                        ),
                    });
                }
            },
            None => None,
        };

        crate::dns::connect_candidates(&candidates, port, connect_timeout, |sock_addr| {
            let tls_parts = tls_parts.clone();
            let conn_slot = conn_slot.clone();
            async move {
                let connect_started = crate::plugins::otel_tracing::backend_attempt_clock();
                let tcp = crate::socket_opts::connect_with_socket_opts(sock_addr)
                    .await
                    .map_err(|e| Http2PoolError::BackendUnavailable {
                        message: format!("Connection refused: {}", e),
                        source: Some(BackendUnavailableSource::Io(e)),
                    })?;
                crate::plugins::otel_tracing::note_backend_tcp_connect_since(connect_started);
                let _ = tcp.set_nodelay(true);
                crate::socket_opts::apply_pooled_tcp_keepalive(
                    "http1_direct_pool",
                    &tcp,
                    keepalive_override,
                    enable_keepalive,
                    keepalive_seconds,
                );
                // Observe the stream rather than duplicating its descriptor
                // (issue #5963): the upload pump samples the kernel send queue
                // to bound a never-draining backend after the upload's last
                // byte (#4411) through a liveness cell, so the pooled
                // connection holds one fd and closes with hyper's IO.
                let (tcp, socket) = crate::proxy::backend_send_queue::ObservedTcpStream::new(tcp);
                debug!(
                    backend = %sock_addr,
                    tls = tls_parts.is_some(),
                    "direct HTTP/1.1 pool dialed a backend connection"
                );
                let sender = match tls_parts {
                    Some((connector, server_name)) => {
                        let tls_started = crate::plugins::otel_tracing::backend_attempt_clock();
                        let mut tls_stream =
                            connector.connect(server_name, tcp).await.map_err(|e| {
                                Http2PoolError::BackendUnavailable {
                                    message: format!("TLS handshake failed: {}", e),
                                    source: Some(BackendUnavailableSource::Tls(e)),
                                }
                            })?;
                        crate::plugins::otel_tracing::note_backend_tls_handshake_since(tls_started);
                        crate::tls::raise_http_write_buffer_limit(tls_stream.get_mut().1);
                        http1_handshake(tls_stream, conn_slot).await?
                    }
                    None => http1_handshake(tcp, conn_slot).await?,
                };
                Ok((sender, socket))
            }
        })
        .await
        .map(|(established, _)| established)
        .map_err(|error| match error {
            crate::dns::CandidateConnectError::TimedOut { last_addr } => {
                Http2PoolError::BackendTimeout {
                    message: format!(
                        "Connect timeout after {}ms establishing HTTP/1.1 to {}",
                        connect_timeout.as_millis(),
                        last_addr
                    ),
                    source: Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backend HTTP/1.1 establishment timed out",
                    )),
                }
            }
            crate::dns::CandidateConnectError::Failed { last_addr, source } => {
                if crate::retry::is_port_exhaustion(&source) {
                    tracing::error!(
                        "http1 direct pool: PORT EXHAUSTION connecting to backend {}: {} — \
                         reduce outbound connection rate or increase net.ipv4.ip_local_port_range",
                        last_addr,
                        source
                    );
                } else {
                    warn!(
                        "http1 direct pool: all DNS candidates failed for backend {} (last={}): {}",
                        host, last_addr, source
                    );
                }
                source
            }
        })
    }
}

impl Http2ConnectionPool {
    /// Check out an exclusive HTTP/1.1 connection to `proxy`'s backend.
    ///
    /// `proxy` must already be the per-target connection proxy
    /// (`resolve_backend_connection_proxy_for_target`). With `fresh`, the idle
    /// set is skipped: used once to replay a request whose reused connection
    /// closed before the request reached the wire.
    ///
    /// Not an `async fn`: it hands back the seamed checkout's future itself,
    /// with a hook that does nothing, so the seam adds no state and no poll
    /// to a request's checkout.
    pub fn checkout_h1(
        &self,
        proxy: &Proxy,
        tls: bool,
        connect_timeout: Duration,
        fresh: bool,
    ) -> impl std::future::Future<Output = Result<Http1Checkout, Http2PoolError>> {
        self.checkout_h1_seamed(proxy, tls, connect_timeout, fresh, || {})
    }

    /// The production HTTP/1.1 checkout body, with one test seam: a hook run
    /// after the drain-epoch sample and the SVID generation read, and BEFORE
    /// the lane lookup.
    ///
    /// Everything between the sample and the lookup is synchronous, so a drain
    /// can only land there from another thread and no test can place one
    /// there by timing. Production passes a hook that does nothing, so a test
    /// through here exercises the production path rather than a parallel one.
    pub(crate) async fn checkout_h1_seamed<F>(
        &self,
        proxy: &Proxy,
        tls: bool,
        connect_timeout: Duration,
        fresh: bool,
        before_lane_lookup: F,
    ) -> Result<Http1Checkout, Http2PoolError>
    where
        F: FnOnce(),
    {
        // A refused destination's TLS lane fails before the idle set and the
        // bounded TLS build queue. Its plaintext lane is unaffected.
        if tls {
            crate::tls::backend::refuse_backend_tls_if_refused(&proxy.resolved_tls)
                .map_err(backend_tls_config_error)?;
        }
        let manager = self.pool.manager();
        // The lane map's drain epoch is sampled BEFORE the SVID generation is
        // read: a rotation advances the generation before it drains, so a
        // generation read here is either current when the drain runs, or the
        // drain's bump comes after this sample and `lane_for_key` keeps this
        // checkout's lane out of the map.
        let drain_epoch = self.h1.drain_epoch();
        let svid_generation = if tls {
            manager.svid_generation_for_proxy(proxy)
        } else {
            None
        };
        before_lane_lookup();
        let enable_keepalive = proxy
            .pool_enable_http_keep_alive
            .unwrap_or(manager.global_pool_config.enable_http_keep_alive);
        let keepalive_seconds = proxy
            .pool_tcp_keepalive_seconds
            .unwrap_or(manager.global_pool_config.tcp_keepalive_seconds);
        let idle_timeout = Duration::from_secs(
            proxy
                .pool_idle_timeout_seconds
                .unwrap_or(manager.global_pool_config.idle_timeout_seconds),
        );
        let lane = HTTP1_POOL_KEY_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            write_http1_pool_key(
                &mut buf,
                proxy,
                tls,
                enable_keepalive,
                keepalive_seconds,
                manager.effective_client_cert_path(proxy),
                manager.effective_client_key_path(proxy),
                svid_generation,
            );
            self.h1.lane_for_key(&buf, drain_epoch)
        });
        if !fresh {
            let now = std::time::Instant::now();
            while let Some(idle) = lane.pop_idle() {
                // Only ready senders are pooled; one that is no longer ready
                // or open is closing, and waiting on it would park this
                // request behind a connection that will never serve it.
                if idle.sender.is_closed() || !idle.sender.is_ready() || idle.expired(now) {
                    lane.counters.count_discarded(&idle, now);
                    continue;
                }
                Http1PoolCounters::count(&lane.counters.reused);
                crate::plugins::otel_tracing::note_backend_connection_reused();
                return Ok(Http1Checkout {
                    lane,
                    sender: idle.sender,
                    socket: idle.socket,
                    reused: true,
                    idle_timeout,
                });
            }
        }
        let setup_started = crate::plugins::otel_tracing::backend_connection_setup_clock();
        // Boxed: the dial (DNS, TCP, TLS handshake) is the cold path, and
        // inlining its state would grow every request's checkout future — and
        // each deadline wrapper around it — by the size of a TLS handshake.
        let (sender, socket) =
            Box::pin(manager.create_h1_connection(proxy, tls, svid_generation, connect_timeout))
                .await?;
        crate::plugins::otel_tracing::note_backend_connection_established_since(setup_started);
        Http1PoolCounters::count(&lane.counters.opened);
        Ok(Http1Checkout {
            lane,
            sender,
            socket,
            reused: false,
            idle_timeout,
        })
    }

    /// Idle direct-H1 connections across all lanes.
    pub fn h1_idle_connections(&self) -> usize {
        self.h1.idle_connections()
    }

    /// Idle connections and lifetime dial, reuse and eviction counts of the
    /// direct HTTP/1.1 pool (issue #6793).
    pub fn h1_pool_stats(&self) -> Http1PoolStats {
        self.h1.stats()
    }
}

/// Outcome of one shard-ring sweep in `get_sender`.
enum ShardProbe {
    /// A usable shard was immediately ready; nothing to fill.
    Ready(Http2Sender),
    /// The start shard was missing or closed and a ready sibling serves the
    /// request; the start shard is created in the background.
    Borrowed(Http2Sender),
    /// The affinity shard is ready but its backend allows fewer concurrent
    /// streams than the frontend connection has open; spill instead.
    OverPeerLimit,
    /// No usable shard was immediately ready.
    Miss,
}

/// Outcome of the synchronous phase-1 sweep in `get_sender`.
enum Phase1 {
    /// A cached sender was immediately ready — short-circuit to the caller
    /// without cloning the pool key or hitting `create_or_get_existing_owned`.
    Hit(Http2Sender),
    /// No shard was immediately ready. Carry the cloned shard key (with
    /// `#<start_shard>` appended) plus the unsharded `base_len` and
    /// `start` so the post-await error fallback can reconstruct shard
    /// keys without recomputing them.
    Miss {
        selected_key: String,
        base_len: usize,
        start: usize,
    },
}

/// Look up or cold-insert a per-base-key round-robin counter.
///
/// The `Some` hit path is a DashMap get plus `Arc` clone — no live-generation
/// load. On the `None` miss, the entry is inserted and then, only if this
/// request captured a numeric SVID generation, compared against the live
/// counter. If rotation already advanced, the exact key is removed so a
/// post-sweep late insert cannot leak when the drain window is zero. The
/// returned `Arc` still belongs to the in-flight request.
pub(crate) fn get_or_seed_rr_counter(
    rr_counters: &DashMap<String, Arc<AtomicUsize>>,
    base_key: &str,
    captured_svid_generation: Option<u64>,
    live_generation: &AtomicU64,
) -> Arc<AtomicUsize> {
    if let Some(existing) = rr_counters.get(base_key) {
        return existing.value().clone();
    }
    let rr = rr_counters
        .entry(base_key.to_owned())
        .or_insert_with(|| Arc::new(AtomicUsize::new(rr_seed())))
        .clone();
    if let Some(captured) = captured_svid_generation
        && live_generation.load(Ordering::Acquire) != captured
    {
        rr_counters.remove(base_key);
    }
    rr
}

/// Thread-local PRNG used to seed per-host round-robin counters on first
/// access so cold-start bursts spread across shards from request #1 rather
/// than all funneling onto shard 0. Uses xorshift64 for zero heap traffic
/// and nanosecond seed time. Shared with `grpc_proxy::GrpcConnectionPool`
/// so both H2 pools seed their counters from the same draw stream.
pub(crate) fn rr_seed() -> usize {
    thread_local! {
        static STATE: Cell<u64> = const { Cell::new(0) };
    }
    STATE.with(|cell| {
        let mut s = cell.get();
        if s == 0 {
            // Mix the thread id with the monotonic time so different
            // threads/workers start on different shards. Falling back to
            // `1` on the astronomically unlikely case where the product
            // is zero keeps the generator from getting stuck on 0.
            use std::time::{SystemTime, UNIX_EPOCH};
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1);
            let tid = thread_id_mix();
            s = nanos ^ tid;
            if s == 0 {
                s = 1;
            }
        }
        // xorshift64 — one multiply-free round, good enough for a uniform
        // shard offset.
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        cell.set(s);
        s as usize
    })
}

/// Mix the current thread id into a `u64` using a stable per-call hash
/// of the `Debug` repr. `ThreadId::as_u64` is unstable; this avoids the
/// nightly-only API while still giving each worker a distinct seed.
fn thread_id_mix() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let id = std::thread::current().id();
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    // `ThreadId` implements Hash; feed it directly.
    std::hash::Hash::hash(&id, &mut h);
    h.finish()
}

/// Classify an `Http2PoolError` into the shared `ErrorClass` taxonomy.
///
/// Prefers **typed source-chain classification** — walks `std::error::Error::source()`
/// looking for `io::Error` kinds (ConnectionRefused, ConnectionReset, TimedOut,
/// BrokenPipe, EADDRNOTAVAIL) and `hyper::Error` variants, mirroring
/// `classify_http3_error`. Falls back to string heuristics only when no typed
/// cause is present (e.g., `Internal` variants with a message-only source, or
/// `BackendUnavailable::Dns` / `InvalidDnsName` markers that don't carry a
/// concrete error value).
///
/// Without this, classification was fragile — swapping `"refused"` for
/// `"denied"` in a wrapper would have silently changed the `error_class` label.
pub fn classify_http2_pool_error(err: &Http2PoolError) -> crate::retry::ErrorClass {
    use crate::retry::ErrorClass;

    // Coalesced-create waiter reconstruction attaches the broadcast payload as
    // `BackendUnavailableSource::Shared`. Prefer its captured ErrorClass so
    // DNS/TLS/timeout/egress/port-exhaustion stay aligned with the creator.
    if let Http2PoolError::BackendUnavailable {
        source: Some(BackendUnavailableSource::Shared(shared)),
        ..
    } = err
    {
        return shared.error_class();
    }

    // A DnsCacheResolver egress-policy denial (a hostname that resolves — or
    // rebinds — to a blocked IP) surfaces here as the typed
    // `BackendUnavailableSource::EgressPolicyDenied` marker. Classify it as the
    // non-retryable, backend-health-neutral DispatchPolicyRejected (DnsLookupError
    // would be retried, connection_error=true, and charged to passive health /
    // adaptive concurrency even though no backend was dialed). Read from the
    // type only: the formatted error chain carries a backend's GOAWAY debug
    // data, which must not be able to claim this class (issue #7811).
    if matches!(
        err,
        Http2PoolError::BackendUnavailable {
            source: Some(BackendUnavailableSource::EgressPolicyDenied(_)),
            ..
        }
    ) {
        return ErrorClass::DispatchPolicyRejected;
    }

    // 0. `BackendSelectedHttp1` is an intentional signal to the dispatcher
    //    — the backend negotiated h1.1 via ALPN and the caller should route
    //    via reqwest. Classify as ProtocolError so operators see this in
    //    logs as a policy/config mismatch rather than a transient fault.
    if matches!(err, Http2PoolError::BackendSelectedHttp1 { .. }) {
        return ErrorClass::ProtocolError;
    }

    // 0b. `maxConnections` refusal: the gateway declined to open a NEW socket
    //     for a destination already at its DestinationRule ceiling. Nothing was
    //     dialed, so this is a pre-wire refusal — `retry_on_connect_failure` may
    //     rotate to another LB target, exactly what the raw-TCP over-cap path
    //     already does. It is deliberately NOT the generic `ConnectionPoolError`:
    //     that class is a backend-health signal, and charging a gateway-side
    //     ceiling against the destination would trip its circuit breaker /
    //     passive health whenever live traffic saturated the cap.
    //     `BackendConnectionLimit` is pre-wire AND health-neutral.
    if matches!(err, Http2PoolError::MaxConnectionsExceeded { .. }) {
        return ErrorClass::BackendConnectionLimit;
    }

    // 1. Walk the typed source chain first — covers io::Error, hyper::Error,
    //    rustls::Error anywhere in the nested chain.
    if let Some(cls) = classify_typed_chain(err) {
        return cls;
    }

    // 2. Marker variants that intentionally do not carry a concrete error
    //    value (DNS resolution failed inside the cache, InvalidDnsName parse
    //    error from rustls ServerName).
    match err {
        Http2PoolError::BackendUnavailable {
            source: Some(BackendUnavailableSource::Dns),
            ..
        } => return ErrorClass::DnsLookupError,
        Http2PoolError::BackendUnavailable {
            source: Some(BackendUnavailableSource::InvalidDnsName),
            ..
        } => return ErrorClass::DnsLookupError,
        _ => {}
    }

    // 3. Internal variants with a Message-only source (no typed cause) — the
    //    message came from our own error builders (CRL / TLS policy / etc.)
    //    so it is always ConnectionPoolError territory.
    if matches!(
        err,
        Http2PoolError::Internal {
            source: Some(InternalSource::Message(_)) | None,
            ..
        }
    ) {
        return ErrorClass::ConnectionPoolError;
    }

    // 4. Last-resort string fallback — preserved for completeness so hand-
    //    crafted tests with bare `BackendUnavailable { source: None }` still
    //    get a meaningful classification. Production paths always populate
    //    a source.
    let message = match err {
        Http2PoolError::BackendUnavailable { message, .. } => message.as_str(),
        Http2PoolError::BackendTimeout { message, .. } => message.as_str(),
        Http2PoolError::Internal { message, .. } => message.as_str(),
        // Already returned above — keep match exhaustive.
        Http2PoolError::BackendSelectedHttp1 { .. } => return ErrorClass::ProtocolError,
        Http2PoolError::MaxConnectionsExceeded { .. } => return ErrorClass::BackendConnectionLimit,
    };
    let lower = message.to_ascii_lowercase();

    match err {
        Http2PoolError::BackendTimeout { .. } => {
            if lower.contains("connect") {
                ErrorClass::ConnectionTimeout
            } else {
                ErrorClass::ReadWriteTimeout
            }
        }
        Http2PoolError::BackendUnavailable { .. } => {
            if crate::retry::is_port_exhaustion_message(&lower) {
                ErrorClass::PortExhaustion
            } else if lower.contains("dns") || lower.contains("resolve") {
                ErrorClass::DnsLookupError
            } else if lower.contains("tls")
                || lower.contains("certificate")
                || lower.contains("handshake")
            {
                ErrorClass::TlsError
            } else if lower.contains("refused") {
                ErrorClass::ConnectionRefused
            } else if lower.contains("reset") {
                ErrorClass::ConnectionReset
            } else if lower.contains("broken pipe") || lower.contains("closed") {
                ErrorClass::ConnectionClosed
            } else if lower.contains("goaway") || lower.contains("protocol") {
                ErrorClass::ProtocolError
            } else {
                ErrorClass::ConnectionPoolError
            }
        }
        Http2PoolError::Internal { .. } => ErrorClass::ConnectionPoolError,
        Http2PoolError::BackendSelectedHttp1 { .. } => ErrorClass::ProtocolError,
        Http2PoolError::MaxConnectionsExceeded { .. } => ErrorClass::BackendConnectionLimit,
    }
}

/// Walk the error source chain, mapping the first recognisable typed variant
/// to an `ErrorClass`. Returns `None` when the chain carries no io/hyper/rustls
/// variant that the taxonomy can pin down.
fn classify_typed_chain(err: &Http2PoolError) -> Option<crate::retry::ErrorClass> {
    use crate::retry::ErrorClass;

    // The HTTP/2 pool is a pure connection-establishment layer — it
    // returns a sender that the caller uses for the actual request.
    // Every error it surfaces happens during DNS / TCP connect / TLS
    // handshake / h2 handshake, all of which are pre-wire. Pass
    // `phase_is_connect=true` so io::ErrorKind::TimedOut maps to
    // `ConnectionTimeout` and a SYN-RST *without* rustls maps to
    // `ConnectionRefused`. A rustls error under that io::Error is
    // `TlsError` (TCP connected, handshake failed). Both classes
    // satisfy `request_reached_wire(class) == false`, so the gateway's
    // `retry_on_connect_failure` fires correctly.
    let phase_is_connect = true;

    // First hop: inspect the immediate `BackendUnavailableSource` so we can
    // map the `Tls` marker to `TlsError` directly. After that we walk the
    // generic source chain looking for io/hyper/rustls variants.
    match err {
        Http2PoolError::BackendUnavailable {
            source: Some(BackendUnavailableSource::Tls(io_err)),
            ..
        } => {
            // The `Tls` marker is a construction-site phase signal: TCP
            // connected and the handshake then failed. Do not let a
            // connect-phase RST/refused collapse win — that would label a
            // TLS failure as `connection_refused`. TimedOut still maps to
            // ConnectionTimeout (handshake stalled); port exhaustion is
            // still PortExhaustion. Everything else is TlsError.
            if matches!(io_err.raw_os_error(), Some(99) | Some(49) | Some(10049)) {
                return Some(ErrorClass::PortExhaustion);
            }
            if io_err.kind() == std::io::ErrorKind::TimedOut {
                return Some(ErrorClass::ConnectionTimeout);
            }
            return Some(ErrorClass::TlsError);
        }
        Http2PoolError::BackendUnavailable {
            source: Some(BackendUnavailableSource::Hyper(hyper_err)),
            ..
        } => {
            if let Some(cls) = classify_hyper_error(hyper_err) {
                return Some(cls);
            }
            // Walk the hyper error's source chain for an inner io::Error.
            let mut current: Option<&(dyn std::error::Error + 'static)> =
                std::error::Error::source(hyper_err as &dyn std::error::Error);
            while let Some(node) = current {
                if let Some(io_err) = node.downcast_ref::<std::io::Error>()
                    && let Some(cls) = classify_io_error(io_err, phase_is_connect)
                {
                    return Some(cls);
                }
                current = node.source();
            }
            return Some(ErrorClass::ProtocolError);
        }
        _ => {}
    }

    // General source-chain walk — handles BackendUnavailable::Io,
    // BackendTimeout, and any Internal::Io / Internal::Rustls paths.
    classify_chain_from(
        std::error::Error::source(err as &dyn std::error::Error),
        phase_is_connect,
    )
}

/// Walk an `std::error::Error` chain starting at `start`, returning the first
/// classification we can pin down from a typed node.
fn classify_chain_from(
    start: Option<&(dyn std::error::Error + 'static)>,
    phase_is_connect: bool,
) -> Option<crate::retry::ErrorClass> {
    use crate::retry::ErrorClass;
    let mut current = start;
    while let Some(node) = current {
        if let Some(io_err) = node.downcast_ref::<std::io::Error>()
            && let Some(cls) = classify_io_error(io_err, phase_is_connect)
        {
            return Some(cls);
        }
        if let Some(hyper_err) = node.downcast_ref::<hyper::Error>()
            && let Some(cls) = classify_hyper_error(hyper_err)
        {
            return Some(cls);
        }
        if node.downcast_ref::<rustls::Error>().is_some() {
            return Some(ErrorClass::TlsError);
        }
        current = node.source();
    }
    None
}

fn classify_io_error(
    io_err: &std::io::Error,
    phase_is_connect: bool,
) -> Option<crate::retry::ErrorClass> {
    use crate::retry::ErrorClass;
    if matches!(io_err.raw_os_error(), Some(99) | Some(49) | Some(10049)) {
        return Some(ErrorClass::PortExhaustion);
    }
    // rustls-under-io (`io::Error::get_ref()`, not `source()`) is a TLS
    // handshake/record failure, not a SYN-RST. Peek before the
    // connect-phase RST collapse so a plaintext origin that resets
    // during ClientHello classifies as TlsError.
    if crate::retry::rustls_error_in_chain(io_err as &(dyn std::error::Error + 'static)) {
        return Some(if phase_is_connect {
            ErrorClass::TlsError
        } else {
            ErrorClass::ConnectionReset
        });
    }
    match io_err.kind() {
        std::io::ErrorKind::TimedOut => Some(if phase_is_connect {
            ErrorClass::ConnectionTimeout
        } else {
            ErrorClass::ReadWriteTimeout
        }),
        std::io::ErrorKind::ConnectionRefused => Some(ErrorClass::ConnectionRefused),
        // Connect-phase RSTs (SYN answered with RST) must NOT classify
        // as `ConnectionReset` because the unified `request_reached_wire`
        // boundary treats that variant as post-wire (mid-stream reset).
        // The H2 pool is a pure connection-establishment layer, so a
        // RST *without* rustls is pre-wire — collapse into
        // `ConnectionRefused`. A TLS handshake that failed after TCP
        // connect is handled by the rustls peek above.
        std::io::ErrorKind::ConnectionReset => Some(if phase_is_connect {
            ErrorClass::ConnectionRefused
        } else {
            ErrorClass::ConnectionReset
        }),
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted => {
            Some(ErrorClass::ConnectionClosed)
        }
        std::io::ErrorKind::UnexpectedEof if !phase_is_connect => {
            Some(ErrorClass::ConnectionClosed)
        }
        // Generic kinds (Other, InvalidData, etc.) commonly wrap
        // TLS / protocol errors — let the caller keep walking.
        _ => None,
    }
}

fn classify_hyper_error(hyper_err: &hyper::Error) -> Option<crate::retry::ErrorClass> {
    use crate::retry::ErrorClass;
    if hyper_err.is_timeout() {
        return Some(ErrorClass::ReadWriteTimeout);
    }
    if hyper_err.is_canceled() {
        // hyper contract: the request was never dispatched onto the wire.
        // Treat as a stale pooled-sender / pool failure (pre-wire).
        return Some(ErrorClass::ConnectionPoolError);
    }
    if hyper_err.is_incomplete_message() {
        return Some(ErrorClass::ConnectionClosed);
    }
    // Generic hyper error — try to detect protocol/GOAWAY in Debug.
    let debug = format!("{:?}", hyper_err);
    if debug.contains("GoAway") || debug.contains("goaway") || debug.contains("Protocol") {
        return Some(ErrorClass::ProtocolError);
    }
    None
}

/// Classify a hyper error from `SendRequest::send_request` on an already-pooled
/// HTTP/2 sender (direct-H2 dispatch).
///
/// `is_canceled` means the request was never dispatched (stale idle /
/// GOAWAY race) and maps pre-wire. Other failures walk the hyper/io chain
/// with `phase_is_connect = false` so mid-stream resets stay post-wire.
/// Unknown errors default to [`ErrorClass::ProtocolError`] (post-wire
/// conservative) rather than inventing a connect-class label.
pub fn classify_pooled_h2_send_request_error(e: &hyper::Error) -> crate::retry::ErrorClass {
    use crate::retry::ErrorClass;
    if let Some(cls) = classify_hyper_error(e) {
        return cls;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> =
        std::error::Error::source(e as &dyn std::error::Error);
    while let Some(node) = current {
        if let Some(io_err) = node.downcast_ref::<std::io::Error>()
            && let Some(cls) = classify_io_error(io_err, /* phase_is_connect */ false)
        {
            return normalize_pooled_h2_send_post_wire_class(cls);
        }
        current = node.source();
    }
    ErrorClass::ProtocolError
}

/// Keep source-chain classifications from turning an already-pooled H2 send
/// into a connect failure.
///
/// `hyper::Error::is_canceled()` is handled before the source-chain walk and is
/// the only proof that this dispatch never reached the wire. An inner
/// `io::ErrorKind::ConnectionRefused` (or a platform port-exhaustion errno)
/// cannot establish that boundary for an already-connected sender, so any
/// connect-only class discovered below the hyper error must fail closed as a
/// post-wire protocol error.
pub(crate) fn normalize_pooled_h2_send_post_wire_class(
    class: crate::retry::ErrorClass,
) -> crate::retry::ErrorClass {
    if crate::retry::request_reached_wire(class) {
        class
    } else {
        crate::retry::ErrorClass::ProtocolError
    }
}

/// Errors specific to HTTP/2 pool operations.
///
/// Each variant carries a human-readable `message` (for logs) and an optional
/// typed `source` so classification can walk the real error chain instead of
/// string-matching on the message. `std::error::Error::source()` is implemented
/// so external consumers (logging, tracing, `anyhow` attach-context) can walk
/// to the root cause.
#[derive(Debug)]
pub enum Http2PoolError {
    /// The backend is reachable in name only — TCP connect failed, TLS
    /// handshake failed, DNS didn't resolve, or an h2 handshake produced an
    /// error. Carries the source so classifiers and logs can dig into the
    /// original cause.
    BackendUnavailable {
        message: String,
        source: Option<BackendUnavailableSource>,
    },
    /// Connection or operation timed out. `source` is populated with an
    /// `io::Error` whose kind is `TimedOut` so classifiers can detect this
    /// via `ErrorKind`, not via the string.
    BackendTimeout {
        message: String,
        source: Option<std::io::Error>,
    },
    /// Internal pool error — certificate loading, TLS policy build,
    /// configuration problems. These are almost always config/setup bugs
    /// rather than transient backend issues; classified as
    /// `ConnectionPoolError`.
    Internal {
        message: String,
        source: Option<InternalSource>,
    },
    /// TLS ALPN negotiation picked `http/1.1` (or no protocol). The direct
    /// HTTP/2 pool cannot speak to this backend — the caller should fall
    /// back to the reqwest path, which handles both h1.1 and h2 via its
    /// own ALPN negotiation. `pool_key` is returned so the caller can log
    /// it and the pool can cache the negative result to short-circuit
    /// future attempts to the same backend.
    BackendSelectedHttp1 { pool_key: String },
    /// The destination is already at its DestinationRule
    /// `connectionPool.tcp.maxConnections` ceiling, so no NEW physical H2
    /// connection may be opened. Classified
    /// [`crate::retry::ErrorClass::BackendConnectionLimit`] — pre-wire AND
    /// health-neutral, matching the raw-TCP path where an over-cap dial fails
    /// before relay, settles the breaker `Neutral`, and `retry_on_connect_failure`
    /// may rotate to another LB target (with its own lane). `get_sender()` first
    /// falls back to any already-established shard, so a capped destination
    /// keeps serving by multiplexing rather than failing.
    MaxConnectionsExceeded { message: String },
}

/// Typed source for `Http2PoolError::BackendUnavailable` so classification can
/// distinguish between IO failures (with an `io::Error` carrying
/// `ErrorKind::ConnectionRefused`, etc.), TLS handshake failures, hyper-level
/// framing errors, and DNS/SNI-name parse failures.
#[derive(Debug)]
pub enum BackendUnavailableSource {
    /// TCP connect or socket layer failure. The inner `io::Error` carries the
    /// typed kind (`ConnectionRefused`, `ConnectionReset`, `TimedOut`, etc.).
    Io(std::io::Error),
    /// TLS handshake failure. Many rustls errors arrive as an `io::Error`
    /// wrapper, but tokio_rustls occasionally surfaces the original
    /// `rustls::Error` — both get classified as `TlsError`.
    Tls(std::io::Error),
    /// HTTP/2 framing/handshake failure from hyper — `is_timeout` or
    /// `is_incomplete_message` further narrow the class; other wording
    /// containing `GoAway` / `Protocol` implies `ProtocolError`.
    Hyper(hyper::Error),
    /// DNS resolution failed inside the shared cache. The upstream error
    /// doesn't downcast to anything useful here, so we carry a marker and
    /// classify as `DnsLookupError`.
    Dns,
    /// The shared DNS cache refused the resolved (or overridden) address under
    /// the backend egress policy: nothing was dialed. Classified as the
    /// non-retryable, backend-health-neutral `DispatchPolicyRejected` from this
    /// variant alone, never from error text (issue #7811).
    EgressPolicyDenied(crate::dns::EgressPolicyDenied),
    /// `rustls::pki_types::ServerName::try_from` rejected the hostname
    /// (invalid SNI label). Classified as `DnsLookupError` because the
    /// remediation is a DNS/config change.
    InvalidDnsName,
    /// Classification captured when broadcasting a coalesced create failure.
    /// Carries no live IO handle; classifiers read [`SharedPoolCreateError::error_class`].
    Shared(crate::pool::SharedPoolCreateError),
}

impl BackendUnavailableSource {
    /// The marker for a failed shared-cache resolve: a typed egress-policy
    /// denial keeps its type, any other failure is a DNS failure.
    fn from_dns_error(error: &anyhow::Error) -> Self {
        match crate::dns::egress_policy_denial_in_chain(error.as_ref()) {
            Some(denial) => Self::EgressPolicyDenied(denial.clone()),
            None => Self::Dns,
        }
    }
}

impl std::error::Error for BackendUnavailableSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) | Self::Tls(e) => Some(e),
            Self::Hyper(e) => Some(e),
            Self::Shared(e) => Some(e),
            Self::EgressPolicyDenied(e) => Some(e),
            Self::Dns | Self::InvalidDnsName => None,
        }
    }
}

impl std::fmt::Display for BackendUnavailableSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{}", e),
            Self::Tls(e) => write!(f, "{}", e),
            Self::Hyper(e) => write!(f, "{}", e),
            Self::Dns => write!(f, "dns resolution failed"),
            Self::EgressPolicyDenied(e) => write!(f, "{}", e),
            Self::InvalidDnsName => write!(f, "invalid dns name"),
            Self::Shared(e) => write!(f, "{}", e),
        }
    }
}

/// [`Http2PoolError`] for a backend TLS config that could not be built,
/// including a refused destination ([`TlsError::Refused`]).
fn backend_tls_config_error(e: TlsError) -> Http2PoolError {
    let message = format!("Failed to build backend TLS config: {}", e);
    let source = match e {
        TlsError::Io { source, .. } => Some(InternalSource::Io(source)),
        TlsError::Pem { .. } | TlsError::Rustls(_) | TlsError::Refused => {
            Some(InternalSource::Message(message.clone()))
        }
    };
    Http2PoolError::Internal { message, source }
}

/// Typed source for `Http2PoolError::Internal`.
#[derive(Debug)]
pub enum InternalSource {
    /// Filesystem read / PEM parse failure.
    Io(std::io::Error),
    /// A string-only error from an upstream helper that doesn't expose a
    /// typed chain. Kept last-resort so we don't pretend we have more
    /// information than we actually do.
    Message(String),
}

impl std::error::Error for InternalSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Message(_) => None,
        }
    }
}

impl std::fmt::Display for InternalSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{}", e),
            Self::Message(m) => write!(f, "{}", m),
        }
    }
}

/// Zero-based field offsets of the backend mTLS client cert and key components
/// inside a direct-H2 pool key. The key is built as
/// `host|port|dns_override|subset|h2mcs|ca|cert|key|sni|san_digest|verify+svid`
/// by `write_http2_pool_key` -> `append_backend_tls_pool_key_fields`; the cert
/// and key fields are credential paths (or inline-PEM digests). Pool-key
/// components escape literal `|` as `%7C` (see `append_pool_key_component`), so
/// splitting on `|` recovers exactly these fields without a separator ever
/// bleeding across a boundary. `h2mcs` is the effective
/// `PoolConfig::for_proxy` stream-cap segment (`none` or a decimal u32).
const POOL_KEY_CLIENT_CERT_FIELD: usize = 6;
const POOL_KEY_CLIENT_KEY_FIELD: usize = 7;

/// Render a direct-H2 pool key with its backend mTLS client cert/key components
/// scrubbed for safe inclusion in logs and error displays.
///
/// The pool key itself must retain the real cert/key components so pools stay
/// partitioned by client identity (see `append_backend_tls_pool_key_fields`); we
/// redact only at the log/Display boundary because the repo rule forbids logging
/// unredacted credential metadata — and a configured cert/key path counts. This
/// runs off the request hot path: it is only reached when a `BackendSelectedHttp1`
/// error is formatted on the H2->reqwest fallback, never during pool-key build.
fn redact_pool_key_tls_material(pool_key: &str) -> String {
    let mut out = String::with_capacity(pool_key.len());
    for (idx, field) in pool_key.split('|').enumerate() {
        if idx != 0 {
            out.push('|');
        }
        if (idx == POOL_KEY_CLIENT_CERT_FIELD || idx == POOL_KEY_CLIENT_KEY_FIELD)
            && !field.is_empty()
        {
            out.push_str("<redacted>");
        } else {
            out.push_str(field);
        }
    }
    out
}

impl std::fmt::Display for Http2PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BackendUnavailable { message, .. } => write!(f, "{}", message),
            Self::BackendTimeout { message, .. } => write!(f, "{}", message),
            Self::Internal { message, .. } => write!(f, "{}", message),
            // The pool key embeds backend mTLS client cert/key components, so
            // redact them before they can reach a log line via this Display.
            Self::BackendSelectedHttp1 { pool_key } => write!(
                f,
                "backend negotiated http/1.1 via ALPN (pool key: {}); falling back to reqwest",
                redact_pool_key_tls_material(pool_key)
            ),
            Self::MaxConnectionsExceeded { message } => write!(f, "{}", message),
        }
    }
}

impl std::error::Error for Http2PoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BackendUnavailable { source, .. } => source
                .as_ref()
                .map(|s| s as &(dyn std::error::Error + 'static)),
            Self::BackendTimeout { source, .. } => source
                .as_ref()
                .map(|s| s as &(dyn std::error::Error + 'static)),
            Self::Internal { source, .. } => source
                .as_ref()
                .map(|s| s as &(dyn std::error::Error + 'static)),
            Self::BackendSelectedHttp1 { .. } => None,
            Self::MaxConnectionsExceeded { .. } => None,
        }
    }
}

impl Http2PoolError {
    /// Return the human-readable message for this error. Used by consumers
    /// that need to propagate the message into a response body or log line.
    pub fn message(&self) -> &str {
        match self {
            Self::BackendUnavailable { message, .. } => message,
            Self::BackendTimeout { message, .. } => message,
            Self::Internal { message, .. } => message,
            // Short static string — this error is a signal, not a user-facing
            // message. The dispatching caller routes via reqwest on this
            // variant rather than surfacing the message to clients.
            Self::BackendSelectedHttp1 { .. } => "backend does not support http/2",
            Self::MaxConnectionsExceeded { message } => message,
        }
    }
}

impl From<crate::pool::SharedPoolCreateError> for Http2PoolError {
    fn from(err: crate::pool::SharedPoolCreateError) -> Self {
        use crate::pool::SharedPoolCreateKind;

        let message = err.message().to_string();
        match err.kind() {
            SharedPoolCreateKind::TimedOut => Self::BackendTimeout {
                message: message.clone(),
                source: Some(std::io::Error::new(std::io::ErrorKind::TimedOut, message)),
            },
            SharedPoolCreateKind::Internal => Self::Internal {
                message: message.clone(),
                source: Some(InternalSource::Message(message)),
            },
            SharedPoolCreateKind::NegotiatedHttp1 => Self::BackendSelectedHttp1 {
                pool_key: err.detail().unwrap_or(err.message()).to_string(),
            },
            // Coalesced waiters must see the SAME typed over-cap refusal the
            // creator produced, so `get_sender`'s already-established-shard
            // fallback and `classify_http2_pool_error`'s pre-wire, health-neutral
            // `BackendConnectionLimit` apply to them identically. Reconstructing it
            // as `BackendUnavailable` would keep the ErrorClass but lose the
            // structural signal.
            SharedPoolCreateKind::MaxConnections => Self::MaxConnectionsExceeded { message },
            // The two protocol kinds are gRPC-pool signals; this pool's creator
            // never emits them.
            SharedPoolCreateKind::ProtocolMismatch
            | SharedPoolCreateKind::ProtocolUnproven
            | SharedPoolCreateKind::Dns
            | SharedPoolCreateKind::Tls
            | SharedPoolCreateKind::ConnectionRefused
            | SharedPoolCreateKind::ConnectionClosed
            | SharedPoolCreateKind::Protocol
            | SharedPoolCreateKind::PortExhaustion
            | SharedPoolCreateKind::DispatchPolicyRejected
            | SharedPoolCreateKind::Unavailable
            | SharedPoolCreateKind::Other => {
                // Always attach the broadcast payload. Reconstructed io/DNS/TLS
                // markers can drift from the creator's captured ErrorClass
                // (egress denial, port exhaustion, ConnectionClosed wire
                // boundary). `classify_http2_pool_error` prefers Shared so
                // waiters keep creator ErrorClass / connection_error / retry
                // semantics without cloning non-Clone sources.
                Self::BackendUnavailable {
                    message,
                    source: Some(BackendUnavailableSource::Shared(err)),
                }
            }
        }
    }
}

impl crate::pool::ShareablePoolCreateError for Http2PoolError {
    fn to_shared(&self) -> crate::pool::SharedPoolCreateError {
        use crate::pool::{SharedPoolCreateError, SharedPoolCreateKind};
        use crate::retry::ErrorClass;

        let error_class = classify_http2_pool_error(self);
        match self {
            Self::BackendSelectedHttp1 { pool_key } => SharedPoolCreateError::new(
                self.message().to_string(),
                SharedPoolCreateKind::NegotiatedHttp1,
                ErrorClass::ProtocolError,
                Some(pool_key.clone()),
            ),
            Self::BackendTimeout { message, .. } => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::TimedOut,
                error_class,
                None,
            ),
            Self::Internal { message, .. } => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::Internal,
                error_class,
                None,
            ),
            // Coalesced waiters must see the same over-cap refusal rather than
            // each redialing a destination that is already at its ceiling. The
            // dedicated kind survives the fan-out (the typed source chain does
            // not), so `From<SharedPoolCreateError>` can rebuild the exact
            // variant.
            Self::MaxConnectionsExceeded { message } => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::MaxConnections,
                error_class,
                None,
            ),
            Self::BackendUnavailable { message, .. } => {
                let kind = match error_class {
                    ErrorClass::DnsLookupError => SharedPoolCreateKind::Dns,
                    ErrorClass::TlsError => SharedPoolCreateKind::Tls,
                    ErrorClass::ConnectionRefused => SharedPoolCreateKind::ConnectionRefused,
                    ErrorClass::ConnectionClosed => SharedPoolCreateKind::ConnectionClosed,
                    ErrorClass::ProtocolError => SharedPoolCreateKind::Protocol,
                    ErrorClass::PortExhaustion => SharedPoolCreateKind::PortExhaustion,
                    ErrorClass::DispatchPolicyRejected => {
                        SharedPoolCreateKind::DispatchPolicyRejected
                    }
                    ErrorClass::ConnectionTimeout | ErrorClass::ReadWriteTimeout => {
                        SharedPoolCreateKind::TimedOut
                    }
                    ErrorClass::ConnectionPoolError => SharedPoolCreateKind::Unavailable,
                    _ => SharedPoolCreateKind::from_error_class(error_class),
                };
                SharedPoolCreateError::new(message.clone(), kind, error_class, None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Inline tests for private internals of the HTTP/2 connection pool.
    //!
    //! These test helpers that are `pub(crate)` at best — promoting them to
    //! `pub` solely for `tests/` access would expose them on the crate's
    //! external API, which we want to avoid.
    //!
    //! The functional behaviour of `get_sender` (burst concurrency against a
    //! live backend) is exercised in `tests/integration/http2_pool_tests.rs`;
    //! the tests below target the specific code-path changes in
    //! `perf/h2-pool-sender-ready-and-grpc-trailer-stall`.
    use super::*;
    use std::collections::HashSet;

    /// Fix 2: the thread-local PRNG that seeds per-host RR counters should
    /// produce non-zero draws. Seeding with `0` would make all cold bursts
    /// land on shard 0, which is the bug we are fixing.
    #[test]
    fn rr_seed_is_non_zero() {
        for _ in 0..64 {
            assert_ne!(rr_seed(), 0, "rr_seed() must never return 0");
        }
    }

    /// Fix 2: consecutive draws from the same thread should differ — the
    /// seed is persisted in a `Cell<u64>` and stepped once per call.
    /// `thread_local!` means the Cell persists across calls from the same
    /// thread; xorshift64 has period ~2^64 - 1 so a collision in a tiny
    /// sample is astronomically unlikely.
    #[test]
    fn rr_seed_draws_diverge_within_thread() {
        let mut seen = HashSet::new();
        for _ in 0..32 {
            seen.insert(rr_seed());
        }
        // 32 independent xorshift draws should all be distinct.
        assert_eq!(
            seen.len(),
            32,
            "expected 32 distinct RR seeds, got {}",
            seen.len()
        );
    }

    /// Fix 2: even when `shard_count` is small (e.g., 4), the seeded RR
    /// counter should cover all shards within a few draws — not get stuck
    /// on one position. Once a host's RR counter is initialized from any
    /// seed, `fetch_add(1) % shard_count` must visit every shard in exactly
    /// `shard_count` picks.
    #[test]
    fn rr_seed_spans_all_shards_for_small_shard_counts() {
        for &shard_count in &[2usize, 4, 8, 16] {
            for _ in 0..32 {
                let rr = AtomicUsize::new(rr_seed());
                let mut visited = vec![false; shard_count];
                for _ in 0..shard_count {
                    let start = rr.fetch_add(1, Ordering::Relaxed) % shard_count;
                    visited[start] = true;
                }
                assert!(
                    visited.iter().all(|v| *v),
                    "shard_count={} should have visited all shards, got {:?}",
                    shard_count,
                    visited
                );
            }
        }
    }

    /// Fix 1: source-level assertion that the 5 ms timeout branch has
    /// been removed from `get_sender`. Protects against a future re-add
    /// of the `tokio::time::timeout(Duration::from_millis(5), ...)` pattern.
    ///
    /// We read our own source file at compile time (`include_str!`) and
    /// check that no line contains the regression pattern. This is a
    /// belt-and-braces guard — cheaper and more specific than a runtime
    /// benchmark, and catches the accidental revert immediately.
    #[test]
    fn no_five_millisecond_sender_ready_wait() {
        let src = include_str!("http2_pool.rs");
        let mut in_test_mod = false;
        for (i, line) in src.lines().enumerate() {
            // Skip the test module itself — the assertion string below
            // would otherwise match.
            if line.contains("#[cfg(test)]") {
                in_test_mod = true;
            }
            if in_test_mod {
                continue;
            }
            assert!(
                !line.contains("Duration::from_millis(5)"),
                "regression: found `Duration::from_millis(5)` at line {} — \
                 the 5 ms sender-ready wait was removed on purpose (see Fix 1 \
                 in perf/h2-pool-sender-ready-and-grpc-trailer-stall). \
                 Open a new connection via `create_or_get_existing_owned` \
                 instead of stalling on a busy shard's `ready()`.",
                i + 1
            );
        }
    }

    /// Fix 1: source-level assertion that `first_live` stash has been
    /// removed. The previous control flow cached the first non-ready
    /// sender into `first_live`, then timed out on it — deleting this
    /// path is the essence of Fix 1.
    #[test]
    fn no_first_live_stash_in_get_sender() {
        let src = include_str!("http2_pool.rs");
        let mut in_test_mod = false;
        for (i, line) in src.lines().enumerate() {
            if line.contains("#[cfg(test)]") {
                in_test_mod = true;
            }
            if in_test_mod {
                continue;
            }
            // Allow the pattern inside comments — we only care about the
            // binding itself.
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") || trimmed.starts_with("///") {
                continue;
            }
            assert!(
                !line.contains("first_live"),
                "regression: `first_live` stash detected at line {}. \
                 Fix 1 removed this branch; restore fix before re-adding.",
                i + 1
            );
        }
    }

    /// Codex P1 follow-up: connect-phase resets must classify as
    /// `ConnectionRefused`, not `ConnectionReset`. The H2 pool is a pure
    /// connection-establishment layer — every io error it surfaces is
    /// pre-wire — so a SYN-RST'd connect attempt and a closed-port
    /// ECONNREFUSED'd connect attempt collapse to the same class. Without
    /// this, the unified `request_reached_wire(ConnectionReset) == true`
    /// boundary would treat the failure as post-wire and skip
    /// `retry_on_connect_failure`.
    #[test]
    fn h2_pool_connect_phase_reset_classifies_as_connection_refused() {
        let err = Http2PoolError::BackendUnavailable {
            message: "Connection refused: ECONNRESET during connect".to_string(),
            source: Some(BackendUnavailableSource::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "synthetic connect-phase RST",
            ))),
        };
        assert_eq!(
            classify_http2_pool_error(&err),
            crate::retry::ErrorClass::ConnectionRefused,
            "H2 pool's io::Error(ConnectionReset) is connect-phase only — \
             must NOT classify as ConnectionReset (which is post-wire). \
             If this fails, the gateway will skip retry_on_connect_failure \
             for SYN-RST'd backends."
        );
        assert!(
            !crate::retry::request_reached_wire(classify_http2_pool_error(&err)),
            "connect-phase RST must be pre-wire so retry_on_connect_failure fires"
        );
    }

    #[test]
    fn h2_pool_connect_phase_timeout_classifies_as_connection_timeout() {
        let err = Http2PoolError::BackendUnavailable {
            message: "TLS handshake timed out".to_string(),
            source: Some(BackendUnavailableSource::Tls(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "synthetic TLS-handshake timeout",
            ))),
        };
        assert_eq!(
            classify_http2_pool_error(&err),
            crate::retry::ErrorClass::ConnectionTimeout,
            "H2 pool TLS-handshake timeout is connect-phase — must NOT \
             classify as ReadWriteTimeout (which is post-wire)"
        );
    }

    #[test]
    fn h2_pool_typed_connection_refused_still_classifies_correctly() {
        // Sanity: ConnectionRefused stays ConnectionRefused.
        let err = Http2PoolError::BackendUnavailable {
            message: "Connection refused".to_string(),
            source: Some(BackendUnavailableSource::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "ECONNREFUSED",
            ))),
        };
        assert_eq!(
            classify_http2_pool_error(&err),
            crate::retry::ErrorClass::ConnectionRefused
        );
    }

    // -----------------------------------------------------------------------
    // HTTP2_POOL_KEY_BUF thread-local helper tests
    //
    // CLAUDE.md mandates that pool keys on the hot path use thread-local
    // `String` buffers via `write!()` for zero-allocation cache hits. Mirrors
    // the pattern in `proxy/backend_capabilities.rs` (`CAPABILITY_KEY_BUF`)
    // and `pool/mod.rs` (`KEY_BUF`). The previous `String::with_capacity(128)`
    // allocation in `get_sender()` ran on every direct-H2 dispatch.
    // -----------------------------------------------------------------------

    use crate::config::types::{
        AuthMode, BackendScheme, BackendTlsConfig, DispatchKind, ResponseBodyMode,
    };
    use crate::time_compat::UtcTimestamp;

    /// Build a minimal `Proxy` for thread-local key tests. Uses HTTPS so the
    /// direct H2 pool path is the realistic codepath.
    fn http2_pool_test_proxy() -> Proxy {
        let now = UtcTimestamp::now();
        Proxy {
            labels: Default::default(),
            id: "p-h2".to_string(),
            namespace: crate::config::types::default_namespace(),
            name: None,
            hosts: vec![],
            listen_path: Some("/".to_string()),
            backend_scheme: Some(BackendScheme::Https),
            dispatch_kind: DispatchKind::from(BackendScheme::Https),
            backend_host: "backend.test".to_string(),
            backend_port: 443,
            backend_path: None,
            strip_listen_path: true,
            preserve_host_header: false,
            backend_connect_timeout_ms: 5_000,
            backend_read_timeout_ms: 30_000,
            backend_write_timeout_ms: 30_000,
            backend_tls_client_cert_path: None,
            backend_tls_client_key_path: None,
            backend_tls_verify_server_cert: true,
            backend_tls_server_ca_cert_path: None,
            resolved_tls: BackendTlsConfig::default_verify(),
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
            created_at: now,
            updated_at: now,
            pending_limit_scope: None,
        }
    }

    #[test]
    fn http2_pool_key_can_partition_on_svid_generation() {
        let proxy = http2_pool_test_proxy();
        let key = pool_key_owned(&proxy, Some(17), &PoolConfig::default());

        assert!(
            key.ends_with("|svidg=17"),
            "workload SVID generation must be represented in the HTTP/2 pool key: {key}"
        );
    }

    #[tokio::test]
    async fn http2_manager_pool_key_uses_global_mtls_fallback() {
        let proxy = http2_pool_test_proxy();
        let env_config = crate::config::EnvConfig {
            backend_tls_client_cert_path: Some("/global/client.pem".to_string()),
            backend_tls_client_key_path: Some("/global/client.key".to_string()),
            ..Default::default()
        };
        let pool = Http2ConnectionPool::new(
            PoolConfig::default(),
            env_config,
            DnsCache::new(DnsConfig::default()),
            None,
            Arc::new(Vec::new()),
        );

        let key = pool.with_pool_key(&proxy, None, |buf| buf.clone());

        assert!(
            key.contains("|/global/client.pem|/global/client.key|"),
            "runtime H2 pool key must include global backend mTLS fallback: {key}"
        );

        // The pool key partitions correctly on the cert/key paths above, but
        // those paths are credential metadata and must never reach a log line.
        // The H2->reqwest fallback formats `BackendSelectedHttp1` via Display,
        // so that rendering must scrub the cert/key components.
        let displayed = Http2PoolError::BackendSelectedHttp1 {
            pool_key: key.clone(),
        }
        .to_string();
        assert!(
            !displayed.contains("/global/client.pem"),
            "mTLS client cert path leaked into H2 fallback log/Display: {displayed}"
        );
        assert!(
            !displayed.contains("/global/client.key"),
            "mTLS client key path leaked into H2 fallback log/Display: {displayed}"
        );
        assert!(
            displayed.contains("<redacted>"),
            "redaction marker missing from H2 fallback Display: {displayed}"
        );
        // Non-credential fields must survive so the log stays useful.
        assert!(
            displayed.contains(&proxy.backend_host),
            "backend host should remain in the redacted fallback Display: {displayed}"
        );
    }

    /// Redaction operates field-positionally on the `|`-delimited pool key:
    /// only the cert (idx 6) and key (idx 7) slots are scrubbed, empty slots
    /// stay empty (no spurious `<redacted>`), and non-TLS fields are preserved.
    #[test]
    fn redact_pool_key_scrubs_only_cert_and_key_fields() {
        // host|port|dns|subset|h2mcs|ca|cert|key|sni|san|verify+svid
        let key = "backend.test|443||sub|none|/etc/ca.pem|/etc/client.crt|/etc/client.key|sni.test|deadbeef|1|svidg=17";
        let redacted = redact_pool_key_tls_material(key);
        assert_eq!(
            redacted,
            "backend.test|443||sub|none|/etc/ca.pem|<redacted>|<redacted>|sni.test|deadbeef|1|svidg=17",
            "only the cert and key fields should be scrubbed"
        );

        // Empty cert/key (the common global-fallback-absent case) must not be
        // replaced with a marker — an empty field carries no credential.
        let empty_tls = "backend.test|443|||none|/etc/ca.pem||||deadbeef|1|svidg=static";
        assert_eq!(
            redact_pool_key_tls_material(empty_tls),
            empty_tls,
            "empty cert/key fields must remain empty"
        );
    }

    #[tokio::test]
    async fn force_drain_svid_generation_removes_rr_counter_keys() {
        let pool = Http2ConnectionPool::default();

        pool.rr_counters.insert(
            "backend|443|fields|svidg=17".to_string(),
            Arc::new(AtomicUsize::new(1)),
        );
        pool.rr_counters.insert(
            "backend|443|fields|svidg=18".to_string(),
            Arc::new(AtomicUsize::new(1)),
        );
        pool.rr_counters.insert(
            "backend|443|fields|svidg=static".to_string(),
            Arc::new(AtomicUsize::new(1)),
        );

        pool.force_drain_svid_generation(17);

        assert!(!pool.rr_counters.contains_key("backend|443|fields|svidg=17"));
        assert!(pool.rr_counters.contains_key("backend|443|fields|svidg=18"));
        assert!(
            pool.rr_counters
                .contains_key("backend|443|fields|svidg=static")
        );
    }

    /// Correctness: the thread-local helper must produce the same byte string
    /// as the long-standing `pool_key_owned()` helper. If these ever diverge
    /// the H2 pool would silently fragment (one allocation path inserts
    /// keys, the other looks them up — a mismatch would never hit a cached
    /// connection).
    fn with_http2_test_pool_key<R>(
        proxy: &Proxy,
        svid_generation: Option<u64>,
        f: impl FnOnce(&mut String) -> R,
    ) -> R {
        with_http2_pool_key(
            proxy,
            &PoolConfig::default(),
            proxy.resolved_tls.client_cert_path.as_deref(),
            proxy.resolved_tls.client_key_path.as_deref(),
            svid_generation,
            f,
        )
    }

    #[test]
    fn with_http2_pool_key_matches_pool_key_owned() {
        let proxy = http2_pool_test_proxy();
        let owned = pool_key_owned(&proxy, None, &PoolConfig::default());
        let from_thread_local = with_http2_test_pool_key(&proxy, None, |buf| buf.clone());
        assert_eq!(
            owned, from_thread_local,
            "thread-local key must equal pool_key_owned bytes — divergence would split the cache"
        );
    }

    /// Correctness across runs: a second `with_http2_pool_key` invocation
    /// against the same `Proxy` must produce the identical key. Catches a
    /// future bug where stale buffer contents leak through if `clear()` is
    /// dropped from `write_http2_pool_key`.
    #[test]
    fn with_http2_pool_key_is_idempotent_across_calls() {
        let proxy = http2_pool_test_proxy();
        let k1 = with_http2_test_pool_key(&proxy, None, |buf| buf.clone());
        // Force the buffer to grow in between by running a different proxy
        // with a longer host through the helper.
        let mut other = http2_pool_test_proxy();
        other.backend_host =
            "very-long-backend-hostname-that-grows-the-buffer.subdomain.example.com".to_string();
        let _ = with_http2_test_pool_key(&other, None, |buf| buf.clone());
        let k2 = with_http2_test_pool_key(&proxy, None, |buf| buf.clone());
        assert_eq!(k1, k2, "same proxy must always yield the same key");
    }

    /// Reuse: repeated `with_http2_pool_key` calls on the same thread must
    /// reuse the underlying heap buffer, not allocate a fresh one each call.
    /// We capture the heap pointer of the buffer's storage between
    /// invocations and assert it never moves once the capacity is large
    /// enough to hold the key. This is the load-bearing assertion for the
    /// CLAUDE.md "zero-allocation hot path" rule.
    #[test]
    fn with_http2_pool_key_reuses_heap_buffer_across_calls() {
        let proxy = http2_pool_test_proxy();

        // Prime the buffer once so the initial capacity is sized to hold
        // the key. The thread-local was constructed with capacity 128
        // (well above the typical key length), so this should not realloc.
        let (first_ptr, first_capacity) =
            with_http2_test_pool_key(&proxy, None, |buf| (buf.as_ptr() as usize, buf.capacity()));
        assert!(
            first_capacity >= 128,
            "expected pre-sized capacity (>=128), got {first_capacity}"
        );

        // Run a tight loop and assert the heap pointer NEVER moves. If the
        // optimization regresses to per-call `String::with_capacity(...)`,
        // the pointer would change on every iteration.
        for i in 0..1024 {
            let (ptr, cap) = with_http2_test_pool_key(&proxy, None, |buf| {
                (buf.as_ptr() as usize, buf.capacity())
            });
            assert_eq!(
                ptr, first_ptr,
                "iteration {i}: heap pointer changed (was {first_ptr:#x}, now {ptr:#x}) — \
                 thread-local buffer was reallocated, defeating the optimization"
            );
            assert_eq!(
                cap, first_capacity,
                "iteration {i}: capacity changed without a heap move — \
                 unexpected, would imply ZST or alias chicanery"
            );
        }
    }

    /// Phase-2 (post-await fallback) compatibility: the `debug_assert_eq!`
    /// in `get_sender`'s error path requires that re-running
    /// `write_http2_pool_key` against the same proxy produces a buffer
    /// whose `len()` equals the `base_len` captured pre-await. If a future
    /// refactor adds non-deterministic content to the key (e.g. timestamps)
    /// the assertion would fire under -C debug-assertions=on.
    #[test]
    fn with_http2_pool_key_base_len_is_stable() {
        let proxy = http2_pool_test_proxy();
        let len1 = with_http2_test_pool_key(&proxy, None, |buf| buf.len());
        let len2 = with_http2_test_pool_key(&proxy, None, |buf| buf.len());
        assert_eq!(
            len1, len2,
            "base_len must be deterministic across calls — \
             the post-await fallback in get_sender relies on this"
        );
    }
}
