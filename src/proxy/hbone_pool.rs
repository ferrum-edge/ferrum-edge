//! Gateway-to-mesh HBONE connection pool.
//!
//! The pool owns HTTP/2 client connections to mesh sidecars on the standard
//! HBONE listener. Each request opens a CONNECT stream to the application port
//! and then speaks ordinary HTTP over the resulting byte tunnel, unless it
//! reuses an inner application connection already held open in a fenced
//! tunnel (`hbone_inner_pool`).

use crate::fips::approved::Sha256;
use bytes::{Buf, Bytes};
use dashmap::DashMap;
use futures_util::FutureExt;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::{Method, Request, StatusCode, Version};
use std::cell::RefCell;
use std::fmt::Write;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, error};

use crate::config::PoolConfig;
use crate::config::types::{Proxy, UpstreamTarget};
use crate::dns::DnsCache;
use crate::identity::{SharedSvidBundle, SvidBundle};
use crate::modes::mesh::hbone::{
    BAGGAGE_HEADER, ISTIO_HBONE_PORT, UdpSourceAssertion, baggage_header_for_source,
    baggage_header_for_udp_source,
};
use crate::pool::{PoolCreateCaller, SharedCreationRole, SharedCreationSlot};
use crate::proxy::mesh_egress_observability::MeshAttempt;
use crate::proxy::mesh_trust_registry::{
    MESH_KEEPALIVE_FAILED_MESSAGE, MeshTransportGate, MeshTransportKind, MeshTransportRegistration,
    MeshTrustRegistry,
};
use crate::retry::{ErrorClass, error_class_log_kind};
use crate::tls::backend::BackendSvidGeneration;
use crate::tls::spiffe::{SpiffeTlsError, build_spiffe_outbound_config};
use arc_swap::ArcSwap;

pub const HBONE_TARGET_TAG: &str = "mesh.hbone";
pub const HBONE_PORT_TAG: &str = "mesh.hbone_port";
/// Optional tag carrying the outer TCP/TLS dial host for an HBONE target. When
/// absent, the target host is both the dial host and CONNECT authority host.
pub const HBONE_DIAL_HOST_TAG: &str = "mesh.hbone_dial_host";
/// Optional tag carrying the inner HBONE CONNECT `:authority` HOST for a target
/// whose `UpstreamTarget.host` is a SCOPED SYNTHETIC identity rather than a real
/// dialable address. This is set for AMBIENT CROSS-CLUSTER targets: their
/// `target.host` is a `(network/gateway, pod IP)`-scoped synthetic so that the
/// load balancer / passive+active health / circuit breaker / retry-exclusion
/// keys (all keyed on `host:port`) never collapse two REMOTE pods that share a
/// pod IP across overlapping CIDRs but are reached through DIFFERENT east-west
/// gateways. The real destination pod addr (the inner CONNECT `:authority` the
/// dest relay dials under the open-relay guard) rides here so dispatch reads it
/// for `app_host` instead of the synthetic `target.host`. ABSENT for every
/// in-cluster target — `target.host` is then both the identity and the CONNECT
/// authority host, byte-identical to the pre-cross-cluster behavior.
pub const HBONE_AUTHORITY_HOST_TAG: &str = "mesh.hbone_authority_host";
/// Prefix of the SCOPED SYNTHETIC `UpstreamTarget.host` minted for AMBIENT
/// CROSS-CLUSTER HBONE targets (see [`HBONE_AUTHORITY_HOST_TAG`]). One shared
/// constant on purpose: the mesh materializer MINTS the synthetic host with it
/// (`modes::mesh::cross_cluster_hbone_synthetic_host`) and SD target validation
/// RECOGNIZES it (`service_discovery::is_synthetic_cross_cluster_hbone_target`)
/// so it can validate the real dial/authority hosts instead of the synthetic
/// identity — if the two strings drifted, every discovered cross-cluster target
/// would fail real-hostname validation and be silently dropped (remote failover
/// vanishes fail-closed).
pub const HBONE_CROSS_CLUSTER_SYNTHETIC_HOST_PREFIX: &str = "mesh-xc-hbone|";
/// Optional tag overriding the server SVID the HBONE mTLS handshake pins. This
/// is used when the peer is a waypoint/relay identity rather than the workload
/// identity carried in [`MESH_SPIFFE_ID_TAG`].
pub const HBONE_PEER_SPIFFE_ID_TAG: &str = "mesh.hbone_peer_spiffe_id";
/// Tag carrying the destination workload's SPIFFE id. When present on a mesh
/// target it is the identity the outbound SVID-mTLS handshake must PIN: the
/// peer's server SVID URI SAN has to equal it exactly, not merely share a trust
/// domain. Stamped by `service_discovery::mesh` tag builders for both HBONE and
/// Sidecar-mTLS targets.
pub const MESH_SPIFFE_ID_TAG: &str = "mesh.spiffe_id";
const MAX_HBONE_WRITE_CHUNK: usize = 16 * 1024;
/// Receive-side `SETTINGS_MAX_HEADER_LIST_SIZE` used when no operator policy has
/// been installed via [`HboneConnectionPool::attach_max_header_list_size`].
///
/// This deliberately matches hyper's own 16 KiB default — the bound every
/// sibling backend transport (`http2_pool.rs`, `grpc_proxy.rs`,
/// `mesh_mtls_pool.rs`) already rides — rather than `h2`'s 16 MiB default, which
/// would let any SVID-holding peer buffer a multi-megabyte response header
/// block per HBONE connection.
pub const HBONE_DEFAULT_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
const ADAPTIVE_STREAM_WINDOW_SIZE: u32 = 16 * 1024 * 1024;
const ADAPTIVE_CONNECTION_WINDOW_SIZE: u32 = 64 * 1024 * 1024;
/// Bounded poll for the peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL` acknowledgement
/// when opening a WebSocket Extended CONNECT over a freshly handshaked H2
/// connection (see [`open_h2_ws_connect_stream_within`]). The setting rides the peer's
/// initial SETTINGS frame, processed asynchronously by the connection driver, so
/// one yield + a few short sleeps let a capable peer's frame land before the dial
/// fails closed. The interval is tiny and the count small: SETTINGS is the first
/// frame, so this resolves in well under a millisecond on a healthy connection.
const EXTENDED_CONNECT_SETTINGS_POLL_ATTEMPTS: u32 = 10;
const EXTENDED_CONNECT_SETTINGS_POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Open CONNECT streams the least-loaded pooled HBONE connection may carry
/// before a checkout tries to add another connection to the key (issue
/// #5465). One raw-`h2` connection is one driver task and one TLS session, so
/// its throughput is bounded no matter how many tunnels it multiplexes;
/// growth is triggered by measured load, never eagerly, and is capped by
/// `http2_connections_per_host`. Same threshold the Sidecar mesh-mTLS pool
/// uses for pending response heads (`MESH_MTLS_GROWTH_PENDING_PER_CONNECTION`).
pub const HBONE_GROWTH_ACTIVE_STREAMS_PER_CONNECTION: usize = 8;
/// After a growth dial fails, the key stays at its current width for this long
/// instead of re-dialing on every pressured checkout.
const HBONE_GROWTH_BACKOFF_SECS: u64 = 10;

thread_local! {
    static HBONE_POOL_KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(160));
}

/// One pooled raw-`h2` CONNECT carrier. Shared by the HBONE pool and the
/// Sidecar mesh-mTLS raw-TCP tunnel lane (issue #7537), which reuse the same
/// selection (`select_least_loaded`), pruning, keepalive eviction and idle
/// sweeper over this entry type.
#[derive(Debug)]
pub(crate) struct HbonePoolEntry {
    pub(crate) transport: MeshH2Transport,
    /// Unix seconds of the last checkout. Stored atomically so the shared-lock
    /// fast path (`try_cached_sender_read`) can refresh recency without taking
    /// the exclusive shard write lock — a busy connection must not be pruned as
    /// idle merely because it is only ever served by the fast path.
    pub(crate) last_used_at: AtomicU64,
    pub(crate) idle_timeout_seconds: u64,
}

impl HbonePoolEntry {
    pub(crate) fn new(transport: MeshH2Transport, idle_timeout_seconds: u64) -> Self {
        Self {
            transport,
            last_used_at: AtomicU64::new(unix_secs()),
            idle_timeout_seconds,
        }
    }
}

/// Outcome of the write-path scan of one key's connections.
enum HboneCheckout {
    /// A live connection with room under its peer's stream cap; `active_streams`
    /// is its load at selection time and `live_connections` the key's width.
    Available {
        transport: MeshH2Transport,
        live_connections: usize,
        active_streams: usize,
    },
    /// Every live connection is at its peer's `SETTINGS_MAX_CONCURRENT_STREAMS`;
    /// `transport` is the least-loaded of them.
    Saturated {
        transport: MeshH2Transport,
        live_connections: usize,
    },
    /// No live connection under this key.
    Empty,
}

/// Result of the shared-lock fast path: a live, ready connection with room
/// under its stream cap, plus what the caller needs to decide about growth.
struct HboneFastCheckout {
    transport: MeshH2Transport,
    live_connections: usize,
    active_streams: usize,
}

/// Measured load of one pooled HBONE connection (issue #5465), shared by the
/// pooled transport, every clone handed out, and every tunnel opened on it.
///
/// `h2::client::SendRequest::clone()` resets the handle's pending-open state,
/// so `ready()` on a fresh clone is always `Ready` on a live connection and
/// says nothing about how many streams the connection is carrying or whether
/// the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is already reached. The pool
/// therefore counts open CONNECT streams itself and samples the peer's cap off
/// every CONNECT response (which cannot arrive before the peer's SETTINGS).
#[derive(Clone, Default)]
pub(crate) struct HboneConnectionLoad(Arc<HboneConnectionLoadInner>);

struct HboneConnectionLoadInner {
    /// CONNECT streams sent on this connection whose tunnel is still alive
    /// (including ones whose CONNECT response is still pending).
    active_streams: AtomicUsize,
    /// The connection's effective CONNECT stream cap: the peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` as of the last CONNECT response,
    /// bounded by `configured_max_streams`. Before the first sample it is
    /// `configured_max_streams`.
    peer_max_streams: AtomicUsize,
    /// The DestinationRule `maxConcurrentStreams` / global pool stream cap
    /// this connection was dialed (and keyed) under; `usize::MAX` when none.
    configured_max_streams: usize,
    /// Wall-clock Unix second at which the last open stream on this
    /// connection closed (issue #7537), `0` before any did. Idle expiry runs
    /// from the later of this and the last checkout, and never while a stream
    /// is open, so a carrier serving a long-lived tunnel is not evicted from
    /// under it (which would strand its `maxConnections` slot).
    last_released_at: AtomicU64,
}

impl Default for HboneConnectionLoadInner {
    fn default() -> Self {
        Self {
            active_streams: AtomicUsize::new(0),
            peer_max_streams: AtomicUsize::new(usize::MAX),
            configured_max_streams: usize::MAX,
            last_released_at: AtomicU64::new(0),
        }
    }
}

impl HboneConnectionLoad {
    /// A load bounded by the configured `maxConcurrentStreams` (issue #7181).
    ///
    /// The cap is part of the outer pool key, and `h2` cannot hold it on its
    /// own: the dial seeds it as `initial_max_send_streams`, but the peer's
    /// initial SETTINGS replace that (with "unlimited" when the peer
    /// advertises nothing). The width decision therefore takes the smaller of
    /// the peer's cap and this one, so a carrier at the operator's cap is
    /// skipped and a sibling dialed while the key has room. `None` keeps the
    /// peer's cap alone.
    fn with_configured_stream_cap(cap: Option<u32>) -> Self {
        let configured_max_streams =
            cap.map_or(usize::MAX, |cap| usize::try_from(cap).unwrap_or(usize::MAX));
        Self(Arc::new(HboneConnectionLoadInner {
            active_streams: AtomicUsize::new(0),
            peer_max_streams: AtomicUsize::new(configured_max_streams),
            configured_max_streams,
            last_released_at: AtomicU64::new(0),
        }))
    }

    #[inline]
    pub(crate) fn active_streams(&self) -> usize {
        self.0.active_streams.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn peer_max_streams(&self) -> usize {
        self.0.peer_max_streams.load(Ordering::Relaxed)
    }

    /// True when one more CONNECT would only queue pending-open inside `h2`
    /// behind the peer's stream cap.
    #[inline]
    pub(crate) fn is_saturated(&self) -> bool {
        self.active_streams() >= self.peer_max_streams()
    }

    /// Account one CONNECT stream from the moment it is sent until the lease
    /// drops with its tunnel (or with the failed open).
    fn lease(&self) -> HboneStreamLease {
        self.0.active_streams.fetch_add(1, Ordering::Relaxed);
        HboneStreamLease(self.clone())
    }

    /// Reserve one CONNECT stream slot only while the connection is under its
    /// effective stream cap (issue #7537). A compare-and-swap, so concurrent
    /// checkouts racing for the last slot cannot overshoot the cap the way a
    /// separate "is it saturated?" read followed by [`Self::lease`] can. The
    /// lease is handed to [`open_h2_connect_stream_reserved`], which counts the
    /// stream from this moment until its tunnel drops. Lock-free: one relaxed
    /// load of the cap and one CAS loop on the counter.
    pub(crate) fn try_reserve(&self) -> Option<HboneStreamLease> {
        let cap = self.peer_max_streams();
        let mut current = self.0.active_streams.load(Ordering::Relaxed);
        loop {
            if current >= cap {
                return None;
            }
            match self.0.active_streams.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(HboneStreamLease(self.clone())),
                Err(observed) => current = observed,
            }
        }
    }

    /// Record the peer's current stream cap. Called once a CONNECT response has
    /// arrived, so the value already reflects the peer's SETTINGS; the h2
    /// lookup takes the connection's internal lock, which is why it runs here
    /// (outside every pool lock) rather than on the checkout scan.
    fn record_peer_max_streams(&self, sender: &SendRequest<Bytes>) {
        let effective = sender
            .current_max_send_streams()
            .min(self.0.configured_max_streams);
        self.0.peer_max_streams.store(effective, Ordering::Relaxed);
    }
}

/// RAII decrement for [`HboneConnectionLoad::active_streams`].
pub(crate) struct HboneStreamLease(HboneConnectionLoad);

impl Drop for HboneStreamLease {
    fn drop(&mut self) {
        // The last stream out starts the connection's idle clock. One clock
        // read, only when the connection goes idle.
        if self.0.0.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0
                .0
                .last_released_at
                .store(unix_secs(), Ordering::Relaxed);
        }
    }
}

/// Whether a pooled connection is idle past its timeout (issue #7537): never
/// while it carries an open stream, and otherwise measured from the later of
/// its last checkout and the moment its last stream closed.
pub(crate) fn pooled_entry_idle_expired(entry: &HbonePoolEntry, now: u64) -> bool {
    if entry.transport.load.active_streams() > 0 {
        return false;
    }
    let last_active = entry.last_used_at.load(Ordering::Relaxed).max(
        entry
            .transport
            .load
            .0
            .last_released_at
            .load(Ordering::Relaxed),
    );
    entry_idle_expired(last_active, entry.idle_timeout_seconds, now)
}

/// One established gateway-to-mesh HTTP/2 transport, carried together with the
/// retirement gate that owns it (issue #3859) and its measured stream load
/// (issue #5465).
///
/// The gate travels WITH the sender rather than living in the pool map, which
/// is the whole point: a caller that clones the sender, takes a tunnel out of
/// the pool, or holds a 1:1 WebSocket/datagram bridge still carries a handle the
/// trust-withdrawal sweep can reach. Cloning is three `Arc` bumps.
#[derive(Clone)]
pub(crate) struct MeshH2Transport {
    pub(crate) sender: SendRequest<Bytes>,
    pub(crate) gate: MeshTransportGate,
    pub(crate) load: HboneConnectionLoad,
    /// Wall-clock Unix second after which this connection's TLS credentials
    /// no longer hold (issue #7537): the earlier of the peer leaf's and this
    /// gateway's own leaf's `notAfter`, as observed at the handshake. A pooled
    /// connection is never handed out past it, so a carrier whose peer SVID
    /// expired cannot keep serving new CONNECT streams on a session the
    /// handshake verified while the credential was still valid. `0` (an
    /// unreadable leaf) is never poolable; `u64::MAX` means unbounded.
    pub(crate) credential_not_after: u64,
}

impl std::fmt::Debug for MeshH2Transport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep diagnostics useful without requiring hyper's sender or the
        // cancellation primitive to expose their internal state. The only
        // transport-lifetime property callers may act on is retirement.
        formatter
            .debug_struct("MeshH2Transport")
            .field("retired", &self.is_retired())
            .field("keepalive_failed", &self.keepalive_failed())
            .field("active_streams", &self.load.active_streams())
            .finish_non_exhaustive()
    }
}

impl MeshH2Transport {
    /// Wrap a sender with a gate that is never retired. For focused tests and
    /// standalone callers that run without a registry.
    #[cfg(test)]
    pub(crate) fn ungoverned(sender: SendRequest<Bytes>) -> Self {
        Self {
            sender,
            gate: MeshTransportGate::new(),
            load: HboneConnectionLoad::default(),
            credential_not_after: u64::MAX,
        }
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.gate.is_retired()
    }

    pub(crate) fn keepalive_failed(&self) -> bool {
        self.gate.keepalive_failed()
    }

    /// True once the wall clock is past [`Self::credential_not_after`]. One
    /// integer compare against the `unix_secs()` the checkout scan already read.
    #[inline]
    pub(crate) fn credential_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs > self.credential_not_after
    }
}

/// The shared CRL list reduced to what can bound a pooled mesh connection:
/// each record's raw issuer `Name` and its `nextUpdate` (Unix seconds). Built
/// once per list (see [`crl_deadline_index`]) and consulted after each
/// handshake by [`CrlDeadlineIndex::not_after_for_peer_chain`].
pub(crate) struct CrlDeadlineIndex {
    records: Vec<(Box<[u8]>, i64)>,
}

impl CrlDeadlineIndex {
    fn build(crls: &[rustls::pki_types::CertificateRevocationListDer<'static>]) -> Self {
        use x509_parser::prelude::FromDer;
        use x509_parser::revocation_list::CertificateRevocationList;

        // A record without a parseable issuer or `nextUpdate` never passed
        // admission; if one appears anyway it bounds nothing here and the
        // verifier refuses any chain it would police.
        let records = crls
            .iter()
            .filter_map(|crl| {
                let (rest, parsed) = CertificateRevocationList::from_der(crl.as_ref()).ok()?;
                if !rest.is_empty() {
                    return None;
                }
                let next_update = parsed.next_update()?.timestamp();
                Some((Box::<[u8]>::from(parsed.issuer().as_raw()), next_update))
            })
            .collect();
        Self { records }
    }

    /// Last wall-clock Unix second at which a connection to the peer that
    /// presented `peer_chain` still holds against every CRL the verifier could
    /// have enforced for it (`nextUpdate - 1`: webpki refuses at
    /// `now >= nextUpdate`), `u64::MAX` when there is none.
    ///
    /// webpki enforces a record's `nextUpdate` only for a record that is
    /// authoritative for a certificate on the verified path, and authority
    /// first requires the record's issuer to equal that certificate's issuer
    /// (there are no indirect CRLs). The path is built from the certificates
    /// the peer presented, so only a record whose issuer is the issuer of a
    /// presented certificate can bound this connection (issue #8054). A record
    /// already past its `nextUpdate` when the dial began cannot have been
    /// authoritative for a chain that then verified (the handshake would have
    /// been refused), so it is left out too; that covers a same-issuer record
    /// scoped away by its distribution point. Both rules only drop records the
    /// verifier did not enforce, so every record it did enforce still bounds
    /// the connection. A presented certificate that cannot be read here makes
    /// every record that was live at dial start count instead.
    pub(crate) fn not_after_for_peer_chain(
        &self,
        peer_chain: &[rustls::pki_types::CertificateDer<'_>],
        dial_started_unix_secs: u64,
    ) -> u64 {
        use x509_parser::prelude::{FromDer, X509Certificate};

        if self.records.is_empty() {
            return u64::MAX;
        }
        let dial_started = i64::try_from(dial_started_unix_secs).unwrap_or(i64::MAX);
        let parsed: Vec<Option<X509Certificate<'_>>> = peer_chain
            .iter()
            .map(|certificate| {
                X509Certificate::from_der(certificate.as_ref())
                    .ok()
                    .filter(|(rest, _)| rest.is_empty())
                    .map(|(_, parsed)| parsed)
            })
            .collect();
        let presented_issuers: Option<Vec<&[u8]>> = parsed
            .iter()
            .map(|certificate| certificate.as_ref().map(|parsed| parsed.issuer().as_raw()))
            .collect();
        self.records
            .iter()
            .filter(|(_, next_update)| *next_update > dial_started)
            .filter(|(issuer, _)| {
                presented_issuers
                    .as_ref()
                    .is_none_or(|issuers| issuers.iter().any(|presented| *presented == &issuer[..]))
            })
            .map(|(_, next_update)| u64::try_from(next_update.saturating_sub(1)).unwrap_or(0))
            .min()
            .unwrap_or(u64::MAX)
    }
}

/// The [`CrlDeadlineIndex`] of `crls`. Parsing a large CRL set on every dial
/// would be wasted work, so the index for the most recent set (by `Arc`
/// identity) is cached; dials are the cold path and the lock is held only for
/// the comparison.
pub(crate) fn crl_deadline_index(crls: &crate::tls::CrlList) -> Arc<CrlDeadlineIndex> {
    type Cached = Option<(crate::tls::CrlList, Arc<CrlDeadlineIndex>)>;
    static CACHE: std::sync::Mutex<Cached> = std::sync::Mutex::new(None);
    if crls.is_empty() {
        return Arc::new(CrlDeadlineIndex {
            records: Vec::new(),
        });
    }
    if let Ok(cache) = CACHE.lock()
        && let Some((cached, index)) = cache.as_ref()
        && Arc::ptr_eq(cached, crls)
    {
        return Arc::clone(index);
    }
    let index = Arc::new(CrlDeadlineIndex::build(crls));
    if let Ok(mut cache) = CACHE.lock() {
        *cache = Some((Arc::clone(crls), Arc::clone(&index)));
    }
    index
}

/// The pooled-connection deadline: the verified peer leaf's `notAfter`, the
/// gateway's own, and the CRLs that could have been enforced for the peer
/// chain. Shared by the HBONE / CONNECT-tunnel and the Sidecar HTTP pools.
///
/// A connection that would be born past its deadline is never reused, so
/// every request pays a fresh handshake; that is logged (sampled) because it
/// means some credential or CRL in force is already stale.
pub(crate) fn pooled_credential_not_after(
    peer_chain: Option<&[rustls::pki_types::CertificateDer<'_>]>,
    gateway_not_after: u64,
    crl_index: &CrlDeadlineIndex,
    dial_started_unix_secs: u64,
) -> u64 {
    let peer_chain = peer_chain.unwrap_or(&[]);
    let peer_not_after = peer_chain
        .first()
        .map(|leaf| leaf_not_after_unix_secs(leaf.as_ref()))
        .unwrap_or(0);
    let crl_not_after = crl_index.not_after_for_peer_chain(peer_chain, dial_started_unix_secs);
    let credential_not_after = peer_not_after.min(gateway_not_after).min(crl_not_after);
    let now = unix_secs();
    if now > credential_not_after {
        crate::warn_sampled!(
            peer_bound_expired = now > peer_not_after,
            gateway_bound_expired = now > gateway_not_after,
            crl_bound_expired = now > crl_not_after,
            "mesh mTLS connection is past its credential deadline at handshake and will not be \
             reused; every request pays a new handshake until the stale credential or CRL is \
             refreshed"
        );
    }
    credential_not_after
}

/// The SPIFFE ID in the leaf certificate a mesh peer presented (issue #8094).
///
/// Call only on the peer chain of a completed mesh handshake: the SPIFFE
/// verifier has then already checked the chain, the trust domain, and any
/// pinned identity, so this value is proven, not claimed. Runs once per
/// connection; the shared string lives on the connection's
/// [`MeshTransportGate`], so requests copy it without allocating.
pub(crate) fn verified_peer_spiffe_id(
    peer_chain: Option<&[rustls::pki_types::CertificateDer<'_>]>,
) -> Option<Arc<str>> {
    let leaf = peer_chain?.first()?;
    let id = crate::identity::spiffe::extract_spiffe_id_from_cert(leaf.as_ref()).ok()?;
    Some(Arc::from(id.as_str()))
}

/// `notAfter` of a DER leaf as wall-clock Unix seconds, `0` when the leaf
/// cannot be parsed (so a credential whose expiry cannot be read is never
/// pooled) and when it predates the epoch.
pub(crate) fn leaf_not_after_unix_secs(leaf_der: &[u8]) -> u64 {
    use crate::plugins::utils::cert_validity::CertValidityWindow;
    use x509_parser::prelude::*;

    let Ok((_, parsed)) = X509Certificate::from_der(leaf_der) else {
        return 0;
    };
    CertValidityWindow::from_certificate(&parsed)
        .map(|validity| u64::try_from(validity.not_after_unix).unwrap_or(0))
        .unwrap_or(0)
}

/// Handle the HBONE pool's keepalive task uses to evict *this* transport from
/// the pool map (issue #4162). Identity is the gate `Arc`, so a newer entry
/// under the same key is left alone.
#[derive(Clone)]
pub(crate) struct HboneKeepalivePoolHandle {
    entries: Arc<DashMap<String, Vec<HbonePoolEntry>>>,
    key: String,
    /// Which pool's eviction counter the removal is charged to: the HBONE
    /// pool or the Sidecar mesh-mTLS raw-TCP tunnel lane (issue #7537).
    pool_kind: crate::runtime_metrics::PoolKind,
}

impl HboneKeepalivePoolHandle {
    pub(crate) fn new(
        entries: Arc<DashMap<String, Vec<HbonePoolEntry>>>,
        key: String,
        pool_kind: crate::runtime_metrics::PoolKind,
    ) -> Self {
        Self {
            entries,
            key,
            pool_kind,
        }
    }

    fn evict(&self, gate: &MeshTransportGate) {
        evict_hbone_entry_for_gate(&self.entries, &self.key, gate, self.pool_kind);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HbonePoolError {
    #[error("gateway SVID bundle is not configured")]
    NoSvid,
    #[error("gateway SVID bundle has no leaf certificate")]
    NoLeafCert,
    #[error("DNS resolution failed for {host}: {message}")]
    DnsLookup {
        host: String,
        message: String,
        /// The shared DNS cache refused the address under the backend egress
        /// policy (`dns::EgressPolicyDenied`). Set from the typed marker, never
        /// from `message`, so `error_class()` reports `DispatchPolicyRejected`
        /// (no dial, non-retryable, backend-health neutral) on every mesh path
        /// that classifies this error, and the native-gRPC mesh mapping
        /// rebuilds the marker from it (#7811).
        egress_policy_denied: bool,
    },
    #[error("connect timeout after {timeout_ms}ms to {addr}")]
    ConnectTimeout { addr: String, timeout_ms: u64 },
    #[error("TCP connect failed to {addr}: {source}")]
    Connect {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid mesh TLS server name {host}: {message}")]
    InvalidServerName { host: String, message: String },
    #[error("invalid {HBONE_DIAL_HOST_TAG} tag '{value}' on mesh target: {message}")]
    InvalidDialHostTag { value: String, message: String },
    #[error("invalid {HBONE_AUTHORITY_HOST_TAG} tag '{value}' on mesh target: {message}")]
    InvalidAuthorityHostTag { value: String, message: String },
    #[error("invalid {MESH_SPIFFE_ID_TAG} tag '{value}' on mesh target: {message}")]
    InvalidPeerSpiffeTag { value: String, message: String },
    #[error("SPIFFE TLS config failed: {0}")]
    TlsConfig(#[from] SpiffeTlsError),
    #[error("TLS handshake failed for {host}: {source}")]
    TlsHandshake {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("HTTP/2 handshake failed for {host}: {message}")]
    H2Handshake { host: String, message: String },
    #[error("failed to build HBONE CONNECT request for {authority}: {message}")]
    InvalidConnectRequest { authority: String, message: String },
    #[error("HBONE CONNECT failed for {authority}: {message}")]
    ConnectStream { authority: String, message: String },
    #[error("HBONE CONNECT rejected for {authority} with status {status}")]
    ConnectRejected { authority: String, status: u16 },
    /// The peer answered a Sidecar mesh-mTLS WebSocket Extended CONNECT
    /// (RFC 8441) with a `3xx`-`5xx` application answer: the destination
    /// gateway relayed its backend's refusal of the upgrade (its own
    /// authentication, an Origin check, `404`, `429`, ...). The WebSocket
    /// bridges relay the carried refusal to the client and charge the breaker
    /// with its status exactly as the HTTP path does (GHSA-7x2j-3389-2h35),
    /// rather than turning it into a breaker-tripping `502`. A bare HBONE
    /// CONNECT rejection is the mesh transport's own admission decision and
    /// stays [`Self::ConnectRejected`], as on the HTTP HBONE path.
    #[error("WebSocket Extended CONNECT refused for {authority} with status {status}")]
    WebSocketUpgradeRefused {
        authority: String,
        status: u16,
        refusal: Box<super::WebSocketBackendRefusal>,
    },
    /// A gateway trust authority was withdrawn while this transport was being
    /// established, or the transport it would have reused has since been
    /// retired (issue #3859). Fail closed: the connection is dropped rather
    /// than pooled or returned. The message is deliberately fixed and carries
    /// no trust material, subject, key id, fingerprint, or peer identity.
    #[error(
        "gateway-to-mesh transport refused: gateway trust authority withdrawn before the connection could be admitted"
    )]
    TrustWithdrawn,
    /// The destination is already at its DestinationRule
    /// `connectionPool.tcp.maxConnections` ceiling, so no NEW physical tunnel
    /// connection may be opened. Nothing was dialed — a pre-wire, health-neutral
    /// refusal classified `BackendConnectionLimit`, and NOT a capability failure
    /// (the peer's HBONE/mesh-mTLS support is unchanged; only the gateway's own
    /// ceiling was reached).
    #[error("backend maxConnections reached for {host}:{port}: {current} open (cap {cap})")]
    MaxConnectionsExceeded {
        host: String,
        port: u16,
        current: u64,
        cap: u64,
    },
    #[error(
        "peer at {authority} did not negotiate SETTINGS_ENABLE_CONNECT_PROTOCOL; \
         cannot open a WebSocket Extended CONNECT (RFC 8441) stream"
    )]
    ExtendedConnectUnsupported { authority: String },
    /// Cross-cluster east-west Ambient target with a missing / empty
    /// `mesh.eastwest_sni` tag — the per-port alias SNI the remote gateway's
    /// passthrough routes on is mandatory (never dial the gateway IP as SNI).
    /// A PRE-WIRE fail-closed reject: no gateway is dialed. Mirrors the Sidecar
    /// `MeshMtlsDialError::MissingCrossClusterSni` so the WebSocket egress path
    /// can box a TYPED error that `classify_boxed_setup_error` recognizes as
    /// pre-wire (issue #2010 codex).
    #[error(
        "cross-cluster Ambient HBONE target missing mesh.eastwest_sni \
         (fail closed, never dial the gateway address as SNI)"
    )]
    MissingCrossClusterSni,
    /// Cross-cluster east-west Ambient target with a missing / empty /
    /// unparseable `mesh.trust_domain` tag — the remote trust domain verification
    /// is scoped to is mandatory (never fall back to any-federated verification).
    /// A PRE-WIRE fail-closed reject: no gateway is dialed.
    #[error(
        "cross-cluster Ambient HBONE target missing mesh.trust_domain \
         (fail closed, never any-federated verification)"
    )]
    MissingCrossClusterTrustDomain,
    /// Cross-cluster east-west Ambient target with a missing / empty
    /// `mesh.hbone_authority_host` tag. For a cross-cluster target `target.host`
    /// is the SCOPED SYNTHETIC identity (`mesh-xc-hbone|...`), so
    /// `target_hbone_authority_host()` would fall back to that synthetic key as
    /// the inner CONNECT `:authority` — establishing the east-west TLS/H2
    /// connection first and only failing LATER while building the CONNECT to the
    /// synthetic authority. This variant rejects it PRE-WIRE (before any dial),
    /// as the fail-closed invariant requires, so no gateway TLS/H2 connection is
    /// ever opened for a corrupted cross-cluster target. Mirrors the
    /// `MissingCrossClusterSni` / `MissingCrossClusterTrustDomain` pre-wire
    /// rejects (issue #2010 codex).
    #[error(
        "cross-cluster Ambient HBONE target missing mesh.hbone_authority_host \
         (fail closed, never dial to the synthetic identity as CONNECT authority)"
    )]
    MissingCrossClusterAuthorityHost,
}

impl HbonePoolError {
    pub fn error_class(&self) -> ErrorClass {
        match self {
            Self::NoSvid
            | Self::NoLeafCert
            | Self::TlsConfig(_)
            | Self::InvalidDialHostTag { .. }
            | Self::InvalidAuthorityHostTag { .. }
            | Self::InvalidPeerSpiffeTag { .. }
            | Self::MissingCrossClusterSni
            | Self::MissingCrossClusterTrustDomain
            | Self::MissingCrossClusterAuthorityHost => ErrorClass::ConnectionPoolError,
            // Pre-wire, gateway-side policy refusal: the transport is dropped
            // before any request rides it, so a retry may legitimately re-dial
            // under the freshly published trust generation — and the refusal is
            // health-NEUTRAL, because withdrawing a trust root is the operator's
            // own gateway policy, not evidence about the destination workload.
            // The generic `ConnectionPoolError` would open a circuit breaker for
            // every mesh destination the gateway was talking to at the instant
            // of the revocation (issue #3859).
            Self::TrustWithdrawn => ErrorClass::TrustWithdrawn,
            // Gateway policy refused the resolved address: nothing was dialed
            // and the destination said nothing, exactly as on the direct
            // pools (#7811).
            Self::DnsLookup {
                egress_policy_denied: true,
                ..
            } => ErrorClass::DispatchPolicyRejected,
            Self::DnsLookup { .. } | Self::InvalidServerName { .. } => ErrorClass::DnsLookupError,
            Self::ConnectTimeout { .. } => ErrorClass::ConnectionTimeout,
            Self::Connect { source, .. } => {
                if crate::retry::is_port_exhaustion(source) {
                    ErrorClass::PortExhaustion
                } else {
                    match source.kind() {
                        std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset => ErrorClass::ConnectionRefused,
                        std::io::ErrorKind::TimedOut => ErrorClass::ConnectionTimeout,
                        std::io::ErrorKind::BrokenPipe => ErrorClass::ConnectionClosed,
                        _ => ErrorClass::RequestError,
                    }
                }
            }
            Self::TlsHandshake { .. } => ErrorClass::TlsError,
            // The H2 handshake completes before any CONNECT/application
            // request is opened, so immutable retry bodies are safe to replay.
            Self::H2Handshake { .. } => ErrorClass::ConnectionPoolError,
            Self::InvalidConnectRequest { .. }
            | Self::ConnectStream { .. }
            | Self::ConnectRejected { .. }
            | Self::WebSocketUpgradeRefused { .. }
            | Self::ExtendedConnectUnsupported { .. } => ErrorClass::ProtocolError,
            // Pre-wire, gateway-side ceiling refusal: no socket was opened, so
            // `retry_on_connect_failure` may rotate to another LB target with
            // its own admission lane — and the refusal is health-NEUTRAL, so a
            // saturated ceiling never trips the destination's circuit breaker /
            // passive health. That is the full raw-TCP over-cap posture.
            Self::MaxConnectionsExceeded { .. } => ErrorClass::BackendConnectionLimit,
        }
    }

    /// Whether this error is affirmative evidence that the selected peer
    /// cannot establish HBONE with the configured identity/TLS contract.
    ///
    /// DNS, TCP reachability, and post-TLS HTTP/2 preface/handshake errors
    /// fail the current request closed, but they are not capability evidence.
    /// `H2Handshake` is reached only after TLS (including ALPN) already
    /// succeeded; peer restart, EOF, or reset during the H2 handshake is
    /// transient transport loss. Marking any of these `Unsupported` would make
    /// a rolling peer restart permanent: the dispatch gate suppresses every
    /// later tunnel attempt, so live traffic can never prove recovery.
    pub fn is_capability_failure(&self) -> bool {
        match self {
            Self::NoSvid
            | Self::NoLeafCert
            | Self::InvalidServerName { .. }
            | Self::TlsConfig(_) => true,
            Self::TlsHandshake { source, .. } => tls_handshake_is_capability_failure(source),
            _ => false,
        }
    }

    /// A fixed, enumerated, redaction-safe public reason for this failure.
    ///
    /// Issue #3927: the client-visible body used to interpolate `Display`,
    /// which leaks the peer address, the CONNECT authority, and the raw rustls
    /// / SPIFFE verifier text (`invalid peer certificate: BadSignature`,
    /// subject names, trust-domain values). Every arm here is a `&'static str`
    /// chosen from the error VARIANT alone, so no host, address, SPIFFE ID,
    /// certificate subject, trust root, key material, or source-error text can
    /// reach a client through it. The same phrase is the operator-log
    /// `error_phase`; production log records on this path never interpolate
    /// `Display`. `Display` remains useful as the error value itself.
    ///
    /// Keep the reasons coarse: they name the phase that failed, never why the
    /// peer rejected us.
    pub fn public_reason(&self) -> &'static str {
        match self {
            Self::NoSvid | Self::NoLeafCert => "gateway identity unavailable",
            Self::DnsLookup { .. } | Self::InvalidServerName { .. } => "DNS resolution failed",
            Self::ConnectTimeout { .. } => "connect timed out",
            Self::Connect { .. } => "TCP connect failed",
            Self::InvalidDialHostTag { .. }
            | Self::InvalidAuthorityHostTag { .. }
            | Self::InvalidPeerSpiffeTag { .. } => "invalid mesh target metadata",
            Self::TlsConfig(_) => "TLS configuration failed",
            Self::TlsHandshake { .. } => "TLS handshake failed",
            Self::H2Handshake { .. } => "HTTP/2 handshake failed",
            Self::InvalidConnectRequest { .. } | Self::ConnectStream { .. } => {
                "tunnel setup failed"
            }
            Self::ConnectRejected { .. } => "tunnel rejected by peer",
            Self::WebSocketUpgradeRefused { .. } => "WebSocket upgrade refused by peer",
            Self::TrustWithdrawn => "gateway trust authority withdrawn",
            Self::MaxConnectionsExceeded { .. } => "backend connection limit reached",
            Self::ExtendedConnectUnsupported { .. } => "peer does not support WebSocket tunneling",
            Self::MissingCrossClusterSni
            | Self::MissingCrossClusterTrustDomain
            | Self::MissingCrossClusterAuthorityHost => "cross-cluster target misconfigured",
        }
    }

    /// The peer's own CONNECT admission status, when the public body may carry
    /// it. Only [`Self::ConnectRejected`] and the WebSocket Extended CONNECT
    /// refusal ([`Self::WebSocketUpgradeRefused`]) have one; every other
    /// variant returns `None`, so no other failure can grow a numeric suffix.
    ///
    /// A three-digit HTTP status is the coarse outcome of the PEER's admission
    /// decision — not an address, an identity, a certificate subject, or
    /// verifier text — and it is the only thing that separates an
    /// authorization denial (`403`) from a peer outage on an otherwise
    /// identical tunnel refusal. The NodeWaypoint eBPF live gate
    /// (`tests/k8s/node_waypoint_ebpf_live/run.sh`) matches on it to prove a
    /// forged HBONE baggage assertion was refused by destination POLICY rather
    /// than by any other transport failure, so collapsing it into the bare
    /// reason would silently coarsen that security check.
    pub fn public_status(&self) -> Option<u16> {
        match self {
            Self::ConnectRejected { status, .. } | Self::WebSocketUpgradeRefused { status, .. } => {
                Some(*status)
            }
            _ => None,
        }
    }

    /// A cloneable reconstruction of this create failure, broadcast to the
    /// coalesced waiters that joined the same in-flight mesh-pool creation
    /// attempt (issue #5046).
    ///
    /// The mesh pools hand waiters the creator's TYPED error rather than a
    /// sanitized payload, so a waiter's [`Self::error_class`],
    /// [`Self::is_capability_failure`], [`Self::public_reason`],
    /// [`Self::public_status`] and gRPC / H3 taxonomy mapping are identical to
    /// the creator's — the pre-wire classification the retry, circuit-breaker
    /// and capability-gate paths read is preserved exactly, without a second
    /// dial. The match is exhaustive on purpose: a new variant must decide how
    /// it reconstructs rather than silently degrading to a generic shape.
    ///
    /// Only the two `std::io::Error` sources cannot be cloned. They are rebuilt
    /// from the raw OS code when there is one — so both `ErrorKind` and
    /// [`crate::retry::is_port_exhaustion`]'s `raw_os_error()` survive — and
    /// from kind plus text otherwise, which is all
    /// `tls_handshake_is_capability_failure` and `error_class` read.
    pub fn clone_for_broadcast(&self) -> Self {
        match self {
            Self::NoSvid => Self::NoSvid,
            Self::NoLeafCert => Self::NoLeafCert,
            Self::DnsLookup {
                host,
                message,
                egress_policy_denied,
            } => Self::DnsLookup {
                host: host.clone(),
                message: message.clone(),
                egress_policy_denied: *egress_policy_denied,
            },
            Self::ConnectTimeout { addr, timeout_ms } => Self::ConnectTimeout {
                addr: addr.clone(),
                timeout_ms: *timeout_ms,
            },
            Self::Connect { addr, source } => Self::Connect {
                addr: addr.clone(),
                source: clone_io_error(source),
            },
            Self::InvalidServerName { host, message } => Self::InvalidServerName {
                host: host.clone(),
                message: message.clone(),
            },
            Self::InvalidDialHostTag { value, message } => Self::InvalidDialHostTag {
                value: value.clone(),
                message: message.clone(),
            },
            Self::InvalidAuthorityHostTag { value, message } => Self::InvalidAuthorityHostTag {
                value: value.clone(),
                message: message.clone(),
            },
            Self::InvalidPeerSpiffeTag { value, message } => Self::InvalidPeerSpiffeTag {
                value: value.clone(),
                message: message.clone(),
            },
            Self::TlsConfig(source) => Self::TlsConfig(source.clone()),
            Self::TlsHandshake { host, source } => Self::TlsHandshake {
                host: host.clone(),
                source: clone_io_error(source),
            },
            Self::H2Handshake { host, message } => Self::H2Handshake {
                host: host.clone(),
                message: message.clone(),
            },
            Self::InvalidConnectRequest { authority, message } => Self::InvalidConnectRequest {
                authority: authority.clone(),
                message: message.clone(),
            },
            Self::ConnectStream { authority, message } => Self::ConnectStream {
                authority: authority.clone(),
                message: message.clone(),
            },
            Self::ConnectRejected { authority, status } => Self::ConnectRejected {
                authority: authority.clone(),
                status: *status,
            },
            Self::WebSocketUpgradeRefused {
                authority,
                status,
                refusal,
            } => Self::WebSocketUpgradeRefused {
                authority: authority.clone(),
                status: *status,
                refusal: refusal.clone(),
            },
            Self::TrustWithdrawn => Self::TrustWithdrawn,
            Self::MaxConnectionsExceeded {
                host,
                port,
                current,
                cap,
            } => Self::MaxConnectionsExceeded {
                host: host.clone(),
                port: *port,
                current: *current,
                cap: *cap,
            },
            Self::ExtendedConnectUnsupported { authority } => Self::ExtendedConnectUnsupported {
                authority: authority.clone(),
            },
            Self::MissingCrossClusterSni => Self::MissingCrossClusterSni,
            Self::MissingCrossClusterTrustDomain => Self::MissingCrossClusterTrustDomain,
            Self::MissingCrossClusterAuthorityHost => Self::MissingCrossClusterAuthorityHost,
        }
    }
}

/// Rebuild an [`std::io::Error`] for a coalesced create-failure broadcast.
///
/// `std::io::Error` is not `Clone`. A raw-OS error is rebuilt from its code so
/// both `kind()` and `raw_os_error()` survive — the latter is what
/// [`crate::retry::is_port_exhaustion`] walks for `EADDRNOTAVAIL`. Everything
/// else (rustls handshake failures wrapped by `tokio_rustls`, custom errors)
/// keeps its kind and rendered text, which is all
/// [`HbonePoolError::error_class`] and `tls_handshake_is_capability_failure`
/// read from it.
fn clone_io_error(source: &std::io::Error) -> std::io::Error {
    match source.raw_os_error() {
        Some(code) => std::io::Error::from_raw_os_error(code),
        None => std::io::Error::new(source.kind(), source.to_string()),
    }
}

/// Which mesh transport a client-visible dispatch failure came from.
///
/// Issue #3927: the Sidecar SVID-mTLS pool and the Ambient HBONE pool share
/// [`HbonePoolError`] because they share every failure shape, but they are not
/// the same topology and must not describe themselves the same way to a
/// client. A Sidecar outbound dial is plain HTTP/2 over mutual TLS to the peer
/// sidecar's `:15006` inbound listener — there is no HBONE tunnel anywhere in
/// it — so labeling its handshake failure "HBONE backend unavailable" sends the
/// operator to debug a CONNECT tunnel that was never opened. Ambient/waypoint
/// dispatch really does ride HTTP/2 CONNECT over `:15008` and keeps the HBONE
/// wording.
///
/// The label only selects the fixed public noun; classification, retry
/// accounting, and the closed-cardinality operator log fields are identical
/// on both transports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshTransportLabel {
    /// Ambient / waypoint HTTP/2 CONNECT tunnel (`:15008`).
    Hbone,
    /// Sidecar SVID-mTLS to a peer sidecar's inbound listener (`:15006`).
    SidecarMtls,
}

impl MeshTransportLabel {
    /// Client-visible noun for a dispatch failure on this transport.
    pub fn unavailable_noun(self) -> &'static str {
        match self {
            Self::Hbone => "HBONE backend unavailable",
            Self::SidecarMtls => "Sidecar mTLS backend unavailable",
        }
    }

    /// Fixed JSON error body for a dispatch failure with no further public
    /// detail (a post-dial hyper error, where the cause is already in the log).
    pub fn unavailable_body(self) -> &'static str {
        match self {
            Self::Hbone => r#"{"error":"HBONE backend unavailable"}"#,
            Self::SidecarMtls => r#"{"error":"Sidecar mTLS backend unavailable"}"#,
        }
    }

    /// Fixed JSON error body for a name-resolution failure on this transport.
    pub fn dns_failure_body(self) -> &'static str {
        match self {
            Self::Hbone => r#"{"error":"DNS resolution for HBONE backend failed"}"#,
            Self::SidecarMtls => r#"{"error":"DNS resolution for sidecar mTLS backend failed"}"#,
        }
    }

    /// Fixed JSON error body carrying the enumerated public reason from
    /// [`HbonePoolError::public_reason`], plus the peer's own admission status
    /// where [`HbonePoolError::public_status`] reports one. Accept the typed
    /// error rather than a caller-supplied string so the redaction boundary is
    /// structural: a future call site cannot accidentally pass `Display` (or
    /// another peer-derived value) into the client body.
    pub fn unavailable_body_for_error(self, error: &HbonePoolError) -> String {
        match error.public_status() {
            // Peer-decided admission status only (see
            // [`HbonePoolError::public_status`]); it is rendered from a `u16`,
            // so it can carry no peer-controlled text into the JSON body.
            Some(status) => format!(
                r#"{{"error":"{}: {} with status {status}"}}"#,
                self.unavailable_noun(),
                error.public_reason()
            ),
            None => format!(
                r#"{{"error":"{}: {}"}}"#,
                self.unavailable_noun(),
                error.public_reason()
            ),
        }
    }

    /// Operator-log noun for this transport. Used where the client-visible
    /// surface is transport-neutral (body-ceiling refusals) but the log must
    /// still name the right datapath.
    pub fn log_noun(self) -> &'static str {
        match self {
            Self::Hbone => "HBONE",
            Self::SidecarMtls => "Sidecar mTLS",
        }
    }

    /// Fixed `error!` message for a dispatch failure on this transport.
    pub fn dispatch_failure_log_message(self) -> &'static str {
        match self {
            Self::Hbone => "HBONE backend request failed",
            Self::SidecarMtls => "Sidecar mTLS backend request failed",
        }
    }

    /// Emit the operator `error!` record for a pool-setup failure on this
    /// transport.
    ///
    /// Fields are closed-cardinality: `error_kind`, `error_phase` (from
    /// [`HbonePoolError::public_reason`]), and `peer_status` only where
    /// [`HbonePoolError::public_status`] has one. Never interpolates `Display`, so
    /// a host, address, CONNECT authority, tag value, SPIFFE ID, certificate
    /// subject/SAN/issuer/serial/fingerprint, trust root, key id, file path,
    /// verifier message, or peer-controlled string cannot ride this record.
    pub fn log_pool_error(self, proxy_id: &str, err: &HbonePoolError) {
        let error_kind = error_class_log_kind(err.error_class());
        let error_phase = err.public_reason();
        match err.public_status() {
            Some(peer_status) => {
                error!(
                    proxy_id = %proxy_id,
                    error_kind,
                    error_phase,
                    peer_status,
                    "{}",
                    self.dispatch_failure_log_message()
                );
            }
            None => {
                error!(
                    proxy_id = %proxy_id,
                    error_kind,
                    error_phase,
                    "{}",
                    self.dispatch_failure_log_message()
                );
            }
        }
    }

    /// Fixed `error!` message for a tunneled/pooled HTTP failure after the
    /// transport was established.
    pub fn tunneled_failure_log_message(self) -> &'static str {
        match self {
            Self::Hbone => "HBONE tunneled HTTP request failed",
            Self::SidecarMtls => "Sidecar mTLS HTTP request failed",
        }
    }
}

/// Distinguish affirmative TLS protocol/identity rejection from a connection
/// that disappeared while the handshake was in flight. The latter is ordinary
/// peer-restart/reachability loss and must remain retryable so live traffic can
/// prove recovery instead of being suppressed by the capability cache.
fn tls_handshake_is_capability_failure(error: &std::io::Error) -> bool {
    !matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Interrupted
    )
}

/// Per-key coalesced-creation slot for the HBONE pool (issue #5046).
///
/// The broadcast payload is the creator's own typed [`HbonePoolError`], shared
/// behind an `Arc` and rebuilt per waiter with
/// [`HbonePoolError::clone_for_broadcast`], so every waiter's classification,
/// capability verdict and client-visible reason match the creator's exactly.
pub(crate) type HboneCreationSlot = SharedCreationSlot<Arc<HbonePoolError>>;

/// Upper bound on retired-generation records kept while waiting for their
/// drain timers. With `FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS=0` no drain
/// task ever consumes the records, so the registry must be capped or a
/// rotation storm grows it unbounded.
const MAX_RETIRED_SVID_GENERATIONS: usize = 16;
/// Upper bound on fingerprints filed under one generation. Normally a
/// generation retires exactly one fingerprint; a frozen generation counter
/// (starved rotation consumer) funnels every rotation into one bucket, which
/// must not grow unbounded either.
const MAX_RETIRED_FINGERPRINTS_PER_GENERATION: usize = 8;

pub struct HboneConnectionPool {
    entries: Arc<DashMap<String, Vec<HbonePoolEntry>>>,
    /// Per-key creation slots: the serialization mutex the pool has always
    /// used, plus the generation-scoped failure broadcast that releases every
    /// caller queued behind a failed dial instead of letting each repeat it
    /// (issue #5046).
    creation_locks: DashMap<String, Arc<HboneCreationSlot>>,
    /// Per-key unix-seconds deadline before which a failed growth dial is not
    /// retried (issue #5465). Written only when growth fails; pruned with the
    /// idle sweep.
    growth_backoff_until: DashMap<String, u64>,
    gateway_svid: SharedSvidBundle,
    crls: crate::tls::SharedCrlList,
    svid_identity_cache: ArcSwap<Option<HboneSvidIdentityCache>>,
    /// Shared backend SVID generation counter (same `Arc` the HTTP/H2/gRPC/H3
    /// pools stamp into their `|svidg=` key fields). HBONE keys embed the SVID
    /// *fingerprint* instead, so the identity cache stamps the generation it
    /// was built under and `retired_svid_fingerprints` maps each retired
    /// generation back to its fingerprint(s) for the rotation drain.
    backend_svid_generation: BackendSvidGeneration,
    /// generation -> fingerprints that were current under that generation but
    /// have since rotated out. Written only on rotation (cold path); consumed
    /// and removed by `force_drain_svid_generation`.
    retired_svid_fingerprints: DashMap<u64, Vec<Arc<str>>>,
    dns_cache: DnsCache,
    pool_config: PoolConfig,
    last_idle_prune_unix_secs: AtomicU64,
    /// Shared gateway-wide DestinationRule `connectionPool.tcp.maxConnections`
    /// counter, installed once by `ProxyState` via
    /// [`HboneConnectionPool::attach_backend_conn_limit`]. Unset for focused
    /// tests and standalone callers, in which case no cap is enforced.
    backend_conn_limit: OnceLock<crate::backend_conn_limit::SharedBackendConnectionLimiter>,
    /// Gateway-to-mesh transport ownership registry (issue #3859), installed
    /// once by `ProxyState`. Unset for focused tests and standalone callers, in
    /// which case connections are ungoverned: they dial, pool, and serve exactly
    /// as before, and no trust withdrawal can reach them because no publication
    /// path exists without a `ProxyState` either.
    mesh_trust_registry: OnceLock<Arc<MeshTrustRegistry>>,
    /// Receive-side `SETTINGS_MAX_HEADER_LIST_SIZE` this pool advertises on every
    /// outbound HBONE h2 connection, installed once by `ProxyState` via
    /// [`HboneConnectionPool::attach_max_header_list_size`]. Unset for focused
    /// tests and standalone callers, in which case the builder falls back to
    /// [`HBONE_DEFAULT_MAX_HEADER_LIST_SIZE`] — hyper's own 16 KiB — rather than
    /// `h2`'s 16 MiB default.
    max_header_list_size: OnceLock<u32>,
    /// Source-side pool of APPLICATION connections held open inside fenced
    /// HBONE tunnels (issue #5042 step 2).
    ///
    /// Owned HERE rather than beside the transport pools on `ProxyState`
    /// because an inner connection is only ever as trustworthy as the outer
    /// session it rides: every drain this pool already performs — the SVID
    /// rotation drain by retired leaf fingerprint, a CRL reload, a committed
    /// gateway trust withdrawal — must reach the inner connections too, and
    /// ownership is what makes that structural rather than a list of call
    /// sites somebody has to remember to extend.
    inner_pool: Arc<crate::proxy::hbone_inner_pool::HboneInnerConnectionPool>,
    /// The published request epoch, installed once by `ProxyState` via
    /// [`HboneConnectionPool::attach_request_epoch`] (issue #5042 step 2).
    ///
    /// Read for ONE thing: the admitting proxy's lifecycle generation, which
    /// every inner lease key carries so a proxy that was withdrawn and
    /// recreated inherits no pooled connection. Held here rather than threaded
    /// through the dispatch signatures so the plain-HTTP and native-gRPC paths
    /// resolve it the SAME way and cannot drift. Unset for focused tests and
    /// standalone callers, where it reads as `None` — a key component that is
    /// constant, never one that is wrong.
    request_epoch: OnceLock<Arc<crate::request_epoch::RequestEpochStore>>,
}

/// The SOURCE TLS material a dial started under, for the mid-dial rotation
/// refusal (issue #5042 step 2 review).
///
/// Pointer identity on both slots plus the current leaf fingerprint — the same
/// three facts `get_tunnel_via` compares before it pools an outer transport.
pub struct HboneSourceDialFence {
    svid_slot: Arc<Option<SvidBundle>>,
    crls: crate::tls::CrlList,
    fingerprint: Arc<str>,
}

struct HboneSvidIdentityCache {
    source: Arc<Option<SvidBundle>>,
    identity: crate::identity::SpiffeId,
    fingerprint: Arc<str>,
    /// Backend SVID generation observed when this cache entry was built.
    /// Used to file the fingerprint under the right generation once it
    /// rotates out, so `force_drain_svid_generation(old_gen)` can resolve
    /// the passed generation to the fingerprint embedded in pool keys.
    svid_generation: u64,
    /// The leaf's `notAfter` on the monotonic clock, parsed once when this
    /// entry was built (issue #7166): see
    /// [`HboneConnectionPool::source_credential_identity`]. Derived once, so a
    /// later wall-clock step cannot move it.
    leaf_deadline: Option<tokio::time::Instant>,
}

/// The leaf's credential deadline, as [`HboneSvidIdentityCache::leaf_deadline`]
/// records it. A three-way result: a real `notAfter` bounds the lease; an
/// unparseable or incoherent leaf (or a bundle with no leaf) yields an
/// ALREADY-ELAPSED deadline, because a credential whose expiry the gateway
/// cannot read must never hold a connection open across requests; and a
/// `notAfter` beyond the representable monotonic range yields `None`
/// (`CredentialDeadline::Unbounded`, "no representable bound", NOT "expired").
fn svid_leaf_deadline(bundle: &SvidBundle) -> Option<tokio::time::Instant> {
    use crate::plugins::utils::auth_flow::CredentialDeadline;
    match bundle.cert_chain_der.first() {
        Some(leaf) => {
            match crate::proxy::hbone_admission_fence::parse_leaf_credential_deadline(leaf) {
                CredentialDeadline::Bounded(deadline) => Some(deadline),
                CredentialDeadline::Unbounded => None,
                CredentialDeadline::Invalid => Some(tokio::time::Instant::now()),
            }
        }
        None => Some(tokio::time::Instant::now()),
    }
}

pub(crate) fn effective_connect_timeout_ms_for_policy_port(
    proxy: &Proxy,
    app_policy_port: u16,
) -> u64 {
    proxy
        .dispatch_port_overrides
        .as_ref()
        .and_then(|m| m.get(&app_policy_port))
        .and_then(|o| o.connect_timeout_ms)
        .unwrap_or(proxy.backend_connect_timeout_ms)
}

impl HboneConnectionPool {
    pub fn new(
        pool_config: PoolConfig,
        dns_cache: DnsCache,
        gateway_svid: SharedSvidBundle,
        shard_amount: usize,
    ) -> Self {
        Self::new_with_svid_generation(
            pool_config,
            dns_cache,
            gateway_svid,
            shard_amount,
            Arc::new(AtomicU64::new(0)),
        )
    }

    pub fn new_with_svid_generation(
        pool_config: PoolConfig,
        dns_cache: DnsCache,
        gateway_svid: SharedSvidBundle,
        shard_amount: usize,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        Self::new_with_svid_generation_and_crls(
            pool_config,
            dns_cache,
            gateway_svid,
            Arc::new(Vec::new()),
            shard_amount,
            backend_svid_generation,
        )
    }

    pub fn new_with_svid_generation_and_crls(
        pool_config: PoolConfig,
        dns_cache: DnsCache,
        gateway_svid: SharedSvidBundle,
        crls: crate::tls::CrlList,
        shard_amount: usize,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        Self::new_with_svid_generation_and_shared_crls(
            pool_config,
            dns_cache,
            gateway_svid,
            crate::tls::shared_crl_list(crls),
            shard_amount,
            backend_svid_generation,
        )
    }

    pub fn new_with_svid_generation_and_shared_crls(
        pool_config: PoolConfig,
        dns_cache: DnsCache,
        gateway_svid: SharedSvidBundle,
        crls: crate::tls::SharedCrlList,
        shard_amount: usize,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        let entries = Arc::new(DashMap::with_shard_amount(shard_amount));
        spawn_idle_entry_sweeper(
            &entries,
            &pool_config,
            crate::runtime_metrics::PoolKind::Hbone,
        );
        Self {
            entries,
            creation_locks: DashMap::with_shard_amount(shard_amount),
            growth_backoff_until: DashMap::new(),
            gateway_svid,
            crls,
            svid_identity_cache: ArcSwap::new(Arc::new(None)),
            backend_svid_generation,
            // Low-cardinality, rotation-only map — default sharding is fine.
            retired_svid_fingerprints: DashMap::new(),
            dns_cache,
            pool_config,
            last_idle_prune_unix_secs: AtomicU64::new(0),
            backend_conn_limit: OnceLock::new(),
            mesh_trust_registry: OnceLock::new(),
            max_header_list_size: OnceLock::new(),
            inner_pool: Arc::new(
                crate::proxy::hbone_inner_pool::HboneInnerConnectionPool::new(shard_amount),
            ),
            request_epoch: OnceLock::new(),
        }
    }

    /// Install the published request epoch so inner leases can be keyed by the
    /// admitting proxy's lifecycle generation (issue #5042 step 2). Idempotent;
    /// later calls are ignored.
    pub fn attach_request_epoch(&self, epoch: Arc<crate::request_epoch::RequestEpochStore>) {
        let _ = self.request_epoch.set(epoch);
    }

    /// The admitting proxy's lifecycle generation in the published epoch, or
    /// `None` when no epoch is attached or the proxy is absent from the current
    /// generation (a synthesized relay proxy is absent by design).
    pub fn proxy_lifecycle_generation(&self, proxy: &Proxy) -> Option<u64> {
        self.request_epoch
            .get()?
            .load()
            .plugin_cache
            .proxy_lifecycle_generation(&proxy.namespace, &proxy.id)
    }

    /// The source-side inner application-connection pool (issue #5042 step 2).
    pub fn inner_pool(&self) -> &Arc<crate::proxy::hbone_inner_pool::HboneInnerConnectionPool> {
        &self.inner_pool
    }

    /// The process-lifetime pool default for `pool_enable_http_keep_alive`,
    /// which the publication retention pass resolves per proxy with the same
    /// precedence `PoolConfig::for_proxy` uses.
    pub fn default_enable_http_keep_alive(&self) -> bool {
        self.pool_config.enable_http_keep_alive
    }

    /// Snapshot of the SOURCE TLS material a dial is about to run under
    /// (issue #5042 step 2 review).
    ///
    /// Taken BEFORE the dial and compared with [`Self::source_dial_fence_intact`]
    /// after it, so a nested inner connection is pooled only under material
    /// that is still current — the exact refusal [`Self::get_tunnel_via`]
    /// applies to the OUTER transport, restated for the connection riding
    /// inside it. `None` means this gateway has no usable SVID, which is
    /// already fatal for the dial.
    pub fn source_dial_fence(&self) -> Option<HboneSourceDialFence> {
        let (_, fingerprint) = self.current_svid_identity_cached().ok()?;
        Some(HboneSourceDialFence {
            svid_slot: self.gateway_svid.load_full(),
            crls: self.crls.load_full(),
            fingerprint,
        })
    }

    /// Whether the source TLS material is byte-for-byte the snapshot `fence`
    /// recorded: the same SVID slot pointer (which catches a same-leaf
    /// trust-bundle rotation the fingerprint cannot see), the same CRL slot
    /// pointer, and the same current leaf fingerprint.
    pub fn source_dial_fence_intact(&self, fence: &HboneSourceDialFence) -> bool {
        Arc::ptr_eq(&fence.svid_slot, &self.gateway_svid.load_full())
            && Arc::ptr_eq(&fence.crls, &self.crls.load_full())
            && self
                .current_svid_identity_cached()
                .is_ok_and(|(_, current)| current.as_ref() == fence.fingerprint.as_ref())
    }

    /// The gateway SVID facts every inner lease is keyed and bounded by
    /// (issue #5042 step 2).
    ///
    /// Resolved from the SAME cached identity snapshot
    /// [`Self::get_tunnel_via`] dials with, so a lease's key can never name a
    /// credential generation different from the one its outer session actually
    /// presented. `Err` is the ordinary "this gateway has no usable SVID"
    /// refusal, which is already fatal for the dial itself.
    pub fn source_credential_identity(
        &self,
    ) -> Result<crate::proxy::hbone_inner_pool::HboneSourceCredential, HbonePoolError> {
        // The leaf's own `notAfter`, on the monotonic clock, parsed from the
        // same bundle the dial presents, by the SAME parser the receiver-side
        // fence bounds an inbound tunnel with — so the two halves of issue
        // #5042 cannot disagree about when a credential ends. It is parsed once
        // per SVID snapshot with the identity and fingerprint (issue #7166):
        // no per-request leaf clone, X.509 parse, or wall-clock read. See
        // `svid_leaf_deadline` for the three-way result; the idle timeout and
        // the pool bounds still apply to an unbounded credential.
        let (identity, fingerprint, leaf_deadline) = self.current_svid_credential_cached()?;
        Ok(crate::proxy::hbone_inner_pool::HboneSourceCredential {
            identity,
            fingerprint,
            generation: self.backend_svid_generation.load(Ordering::Acquire),
            leaf_deadline,
        })
    }

    /// Install the gateway-wide `connectionPool.tcp.maxConnections` counter so
    /// HBONE tunnel connections are admitted against the same per-destination
    /// ceiling as every other transport. Idempotent; later calls are ignored.
    pub fn attach_backend_conn_limit(
        &self,
        limiter: crate::backend_conn_limit::SharedBackendConnectionLimiter,
    ) {
        let _ = self.backend_conn_limit.set(limiter);
    }

    /// Install the operator's `FERRUM_MAX_HEADER_SIZE_BYTES` policy (floored at
    /// 16 KiB by `h2_parser_max_header_list_size`) as the receive-side
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` for every outbound HBONE h2 connection
    /// this pool dials. Additive and idempotent (`OnceLock::set`); a pool
    /// constructed without it falls back to
    /// [`HBONE_DEFAULT_MAX_HEADER_LIST_SIZE`], which is hyper's own 16 KiB
    /// default and therefore parity with every sibling backend transport.
    pub fn attach_max_header_list_size(&self, max: u32) {
        let _ = self.max_header_list_size.set(max);
    }

    /// Install the gateway trust ownership registry (issue #3859) so every HBONE
    /// transport this pool dials — pooled, WebSocket 1:1, or datagram 1:1 — is
    /// registered under the accepted gateway trust generation and can be
    /// synchronously retired when an authority is withdrawn. Idempotent; later
    /// calls are ignored.
    pub fn attach_mesh_trust_registry(&self, registry: Arc<MeshTrustRegistry>) {
        let _ = self.mesh_trust_registry.set(registry);
    }

    /// The receive-side `SETTINGS_MAX_HEADER_LIST_SIZE` this pool will advertise
    /// on its next outbound HBONE h2 handshake: the operator policy when one has
    /// been attached, otherwise [`HBONE_DEFAULT_MAX_HEADER_LIST_SIZE`].
    pub fn effective_max_header_list_size(&self) -> u32 {
        self.max_header_list_size
            .get()
            .copied()
            .unwrap_or(HBONE_DEFAULT_MAX_HEADER_LIST_SIZE)
    }

    fn trust_registry(&self) -> Option<&Arc<MeshTrustRegistry>> {
        self.mesh_trust_registry.get()
    }

    /// Resolve the `maxConnections` admission lane for a tunnel dial.
    ///
    /// The lane is keyed by the DIAL host (the peer whose socket is opened) and
    /// the destination's APP/service policy port — never the `:15008` transport
    /// listener — so an HBONE tunnel, a WebSocket session, and a raw-TCP relay
    /// to the same destination share one ceiling.
    fn conn_admission<'a>(
        &'a self,
        proxy: &'a Proxy,
        dial_host: &'a str,
        app_policy_port: u16,
    ) -> Option<crate::backend_conn_limit::PooledConnectionAdmission<'a>> {
        crate::backend_conn_limit::PooledConnectionAdmission::resolve(
            self.backend_conn_limit.get().map(|limiter| &**limiter),
            proxy,
            dial_host,
            app_policy_port,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn warmup_connection_via(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
    ) -> Result<(), HbonePoolError> {
        let (source_identity, fingerprint) = self.current_svid_identity_cached()?;
        let pool_config = self.pool_config.for_proxy(proxy);
        let effective_connect_timeout_ms =
            effective_connect_timeout_ms_for_policy_port(proxy, app_policy_port);
        let connect_timeout = Duration::from_millis(effective_connect_timeout_ms);

        // The capability-warmup probe runs only for in-cluster HBONE targets
        // (cross-cluster targets BYPASS the capability registry — they dial the
        // operator-declared gateway `:15443`, never a probeable `:15008`
        // workload), so trust-domain scope + SNI override are always `None` here.
        let fast_sender = with_hbone_pool_key(
            dial_host,
            app_port,
            hbone_port,
            proxy.dns_override.as_deref(),
            fingerprint.as_ref(),
            expected_peer,
            None,
            None,
            &pool_config,
            |key| self.try_cached_sender_read(key),
        );

        // A capability probe is one short-lived stream: it never widens the key.
        let sender = if let Some(checkout) = fast_sender {
            checkout.transport
        } else {
            let key = with_hbone_pool_key(
                dial_host,
                app_port,
                hbone_port,
                proxy.dns_override.as_deref(),
                fingerprint.as_ref(),
                expected_peer,
                None,
                None,
                &pool_config,
                |key| key.to_string(),
            );
            self.get_or_create_sender(
                proxy,
                dial_host,
                app_host,
                app_port,
                app_policy_port,
                hbone_port,
                expected_peer,
                None,
                None,
                &key,
                &pool_config,
                Some(connect_timeout),
                // The probe's connect budget is capped, so its setup failure
                // is not a joined request's outcome (issue #6032).
                PoolCreateCaller::CapabilityProbe,
            )
            .await?
        };
        tokio::time::timeout(
            connect_timeout,
            self.open_connect_stream(sender, app_host, app_port, &source_identity),
        )
        .await
        .map_err(|_| HbonePoolError::ConnectStream {
            authority: authority_for_host_port(app_host, app_port),
            message: format!(
                "timed out after {}ms waiting for HBONE CONNECT probe response",
                effective_connect_timeout_ms
            ),
        })??;
        Ok(())
    }

    pub fn pool_size(&self) -> usize {
        self.entries.iter().map(|entry| entry.value().len()).sum()
    }

    fn current_svid_identity_cached(
        &self,
    ) -> Result<(crate::identity::SpiffeId, Arc<str>), HbonePoolError> {
        self.current_svid_credential_cached()
            .map(|(identity, fingerprint, _)| (identity, fingerprint))
    }

    /// [`Self::current_svid_identity_cached`] plus the cached leaf deadline,
    /// all from ONE identity-cache entry.
    fn current_svid_credential_cached(
        &self,
    ) -> Result<
        (
            crate::identity::SpiffeId,
            Arc<str>,
            Option<tokio::time::Instant>,
        ),
        HbonePoolError,
    > {
        let snapshot = self.gateway_svid.load_full();
        let cached = self.svid_identity_cache.load_full();
        if let Some(cache) = cached.as_ref()
            && Arc::ptr_eq(&cache.source, &snapshot)
        {
            return Ok((
                cache.identity.clone(),
                cache.fingerprint.clone(),
                cache.leaf_deadline,
            ));
        }

        let bundle = snapshot.as_ref().as_ref().ok_or(HbonePoolError::NoSvid)?;
        let identity = bundle.spiffe_id.clone();
        let fingerprint: Arc<str> = Arc::from(svid_fingerprint(bundle)?);
        let leaf_deadline = svid_leaf_deadline(bundle);
        if let Some(previous) = cached.as_ref() {
            // The SVID slot rotated: file the outgoing fingerprint under the
            // generation it was current for, so the delayed drain task can
            // resolve `force_drain_svid_generation(old_gen)` to it. Slot
            // stores are change-gated by the rotation watcher, so EVERY
            // rebuild is a genuine material change — record even when the
            // fingerprint is unchanged (a trust-bundle-only rotation keeps
            // the leaf, but sessions verified against the previous bundle
            // must still not outlive the drain window). A same-as-current
            // fingerprint record makes that drain force a one-time reconnect
            // wave for keys that are also current; that churn is the intent.
            self.record_retired_fingerprint(previous.svid_generation, previous.fingerprint.clone());
        }
        self.svid_identity_cache
            .store(Arc::new(Some(HboneSvidIdentityCache {
                source: snapshot,
                identity: identity.clone(),
                fingerprint: fingerprint.clone(),
                svid_generation: self.backend_svid_generation.load(Ordering::Acquire),
                leaf_deadline,
            })));
        Ok((identity, fingerprint, leaf_deadline))
    }

    fn record_retired_fingerprint(&self, generation: u64, fingerprint: Arc<str>) {
        // Bound the per-generation list as well as the generation count: when
        // the rotation consumer is starved or dead, every rotation stamps the
        // same frozen generation and would grow one Vec unbounded while the
        // key-count cap below never trips. Overflow is drained immediately
        // (early is safe, never is not). Drains happen after the shard guard
        // is released.
        let mut overflowed: Vec<Arc<str>> = Vec::new();
        {
            let mut retired = self
                .retired_svid_fingerprints
                .entry(generation)
                .or_default();
            if !retired
                .iter()
                .any(|existing| existing.as_ref() == fingerprint.as_ref())
            {
                retired.push(fingerprint);
            }
            while retired.len() > MAX_RETIRED_FINGERPRINTS_PER_GENERATION {
                overflowed.push(retired.remove(0));
            }
        }
        if !overflowed.is_empty() {
            self.drain_retired_fingerprints(&overflowed);
        }
        // Cap the registry: with the drain window disabled nothing consumes
        // these records, and a rotation storm must not grow them unbounded.
        // An evicted record's drain timer may not have fired yet (or drains
        // may be disabled entirely) — dropping it silently would leak its
        // sessions past the configured drain window, so drain the evicted
        // fingerprints immediately: early is safe, never is not. Cold path
        // (rotation only), so the min-scan eviction is fine.
        while self.retired_svid_fingerprints.len() > MAX_RETIRED_SVID_GENERATIONS {
            let Some(oldest) = self
                .retired_svid_fingerprints
                .iter()
                .map(|entry| *entry.key())
                .min()
            else {
                break;
            };
            if let Some((_, evicted)) = self.retired_svid_fingerprints.remove(&oldest) {
                self.drain_retired_fingerprints(&evicted);
            }
        }
    }

    /// Remove every pool entry and creation lock whose key embeds one of the
    /// `retired` SVID fingerprints.
    fn drain_retired_fingerprints(&self, retired: &[Arc<str>]) {
        let fingerprint_retired = |key: &str| {
            hbone_key_svid_fingerprint(key)
                .is_some_and(|fingerprint| retired.iter().any(|fp| fp.as_ref() == fingerprint))
        };
        let mut evicted = 0usize;
        self.entries.retain(|key, entries| {
            let drain = fingerprint_retired(key);
            if drain {
                evicted = evicted.saturating_add(entries.len());
            }
            !drain
        });
        self.creation_locks
            .retain(|key, _| !fingerprint_retired(key));
        // The inner APPLICATION connections established under those leaves
        // stop being reachable at exactly the moment the outer sessions built
        // from them do (issue #5042 step 2). Their keys embed the same leaf
        // fingerprint, so the two drains resolve the same set.
        self.inner_pool.retire_svid_fingerprints(retired);
        record_hbone_evictions(evicted);
    }

    /// Drain pool entries belonging to the retired SVID `generation` — and to
    /// any older generation whose record is still pending.
    ///
    /// Mirrors the `SvidGenerationMatcher` semantics of the HTTP/H2/gRPC/H3
    /// pools: generations NEWER than the passed one are never touched, so
    /// overlapping rotation drain windows (A→B→C within one
    /// `FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS` window) never drain a newer
    /// generation's connections before that generation's own timer fires.
    /// HBONE keys embed the SVID *fingerprint* rather than the generation, so
    /// the identity cache records which fingerprint was current under each
    /// generation and this method resolves the passed generation through that
    /// registry.
    ///
    /// The sweep is `<= generation` rather than `== generation` to close the
    /// slot-swap/generation-store race: the rotation watcher swaps the SVID
    /// slot BEFORE the async rotation consumer advances
    /// `backend_svid_generation`, so traffic landing in that window stamps the
    /// incoming fingerprint with the outgoing generation and the next rotation
    /// files it one generation too low. Drain timers fire in rotation order
    /// with equal delays, so a record misfiled under an already-drained older
    /// generation is picked up by the next drain instead of leaking until idle
    /// pruning.
    pub fn force_drain_svid_generation(&self, generation: u64) {
        // Refresh the identity cache first so a rotation with no HBONE traffic
        // since the SVID slot swap still records the outgoing fingerprint.
        if self.current_svid_identity_cached().is_err() {
            // No SVID in the slot: every pooled connection is stale.
            self.force_drain_all();
            return;
        }

        let stale_generations: Vec<u64> = self
            .retired_svid_fingerprints
            .iter()
            .map(|entry| *entry.key())
            .filter(|recorded| *recorded <= generation)
            .collect();
        let mut retired: Vec<Arc<str>> = Vec::new();
        for stale in stale_generations {
            if let Some((_, fingerprints)) = self.retired_svid_fingerprints.remove(&stale) {
                retired.extend(fingerprints);
            }
        }
        if retired.is_empty() {
            // Nothing was retired at or before this generation: either its
            // fingerprint is still current or it never carried pool entries.
            return;
        }

        self.drain_retired_fingerprints(&retired);
    }

    pub fn force_drain_all(&self) {
        let evicted = self.pool_size();
        self.entries.clear();
        self.creation_locks.clear();
        self.retired_svid_fingerprints.clear();
        // An inner application connection is only ever as trustworthy as the
        // tunnel it rides, so a whole-pool retirement — a CRL reload, a
        // committed gateway trust withdrawal, an SVID slot with nothing in it —
        // clears them too (issue #5042 step 2).
        self.inner_pool.drain_all();
        record_hbone_evictions(evicted);
    }

    /// The effective pool configuration for `proxy`.
    ///
    /// Exposed for the nested-HTTP/2 gRPC transport (issue #3284), which builds
    /// its INNER hyper HTTP/2 client over a byte tunnel this pool opened and
    /// must apply the same per-proxy flow-control / frame-size settings the
    /// outer HBONE connection uses.
    pub(crate) fn pool_config_for(&self, proxy: &Proxy) -> PoolConfig {
        self.pool_config.for_proxy(proxy)
    }

    /// Open a pooled bare HBONE CONNECT byte tunnel. The HTTP/2 connection is
    /// dialed to `dial_host:hbone_port`; the CONNECT `:authority` is
    /// `app_host:app_port`. The ordinary Ambient path passes the same host for
    /// both. NodeWaypoint secured egress passes the destination NodeWaypoint as
    /// `dial_host` while preserving the selected workload IP/DNS as `app_host`.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_tunnel_via(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        // CROSS-CLUSTER east-west scope: `expected_trust_domain` scopes the
        // server-cert verifier to a single remote trust domain and `sni_override`
        // sets the outer-TLS SNI to the destination service port's alias so the remote
        // east-west gateway's SNI passthrough routes the dial. Both `None` for
        // the in-cluster Ambient/Waypoint/NodeWaypoint egress callers (the pinned
        // peer constrains the domain; SNI = dial host). They are part of the pool
        // KEY so a cross-cluster session (verified against TD-B for service-X) is
        // never reused for a different TD / SNI.
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        asserted_source_identity: Option<&crate::identity::SpiffeId>,
    ) -> Result<H2ConnectTunnel, HbonePoolError> {
        let (source_identity, fingerprint) = match self.current_svid_identity_cached() {
            Ok(identity) => identity,
            Err(error) => {
                crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::OutboundDial,
                    false,
                );
                return Err(error);
            }
        };
        let hbone_source_identity = asserted_source_identity.unwrap_or(&source_identity);
        let pool_config = self.pool_config.for_proxy(proxy);
        let max_entries = pool_config.http2_connections_per_host.max(1);
        let effective_connect_timeout_ms =
            effective_connect_timeout_ms_for_policy_port(proxy, app_policy_port);
        let connect_timeout = Duration::from_millis(effective_connect_timeout_ms);

        let dial_result = async {
            let fast_sender = with_hbone_pool_key(
                dial_host,
                app_port,
                hbone_port,
                proxy.dns_override.as_deref(),
                fingerprint.as_ref(),
                expected_peer,
                sni_override,
                expected_trust_domain,
                &pool_config,
                |key| self.try_cached_sender_read(key),
            );

            let sender = if let Some(checkout) = fast_sender {
                // The least-loaded connection is carrying at least the growth
                // threshold of open tunnels and the key has room: try to widen
                // (issue #5465). Growth is opportunistic — a busy creation
                // lock, a backoff, or a failed dial all leave this tunnel on
                // the connection it already has.
                if checkout.live_connections < max_entries
                    && checkout.active_streams >= HBONE_GROWTH_ACTIVE_STREAMS_PER_CONNECTION
                {
                    let key = with_hbone_pool_key(
                        dial_host,
                        app_port,
                        hbone_port,
                        proxy.dns_override.as_deref(),
                        fingerprint.as_ref(),
                        expected_peer,
                        sni_override,
                        expected_trust_domain,
                        &pool_config,
                        |key| key.to_string(),
                    );
                    match self
                        .try_grow_sender(
                            proxy,
                            dial_host,
                            app_host,
                            app_port,
                            app_policy_port,
                            hbone_port,
                            expected_peer,
                            expected_trust_domain,
                            sni_override,
                            &key,
                            &pool_config,
                            max_entries,
                            connect_timeout,
                        )
                        .await
                    {
                        Some(grown) => grown,
                        None => checkout.transport,
                    }
                } else {
                    checkout.transport
                }
            } else {
                let key = with_hbone_pool_key(
                    dial_host,
                    app_port,
                    hbone_port,
                    proxy.dns_override.as_deref(),
                    fingerprint.as_ref(),
                    expected_peer,
                    sni_override,
                    expected_trust_domain,
                    &pool_config,
                    |key| key.to_string(),
                );
                self.get_or_create_sender(
                    proxy,
                    dial_host,
                    app_host,
                    app_port,
                    app_policy_port,
                    hbone_port,
                    expected_peer,
                    expected_trust_domain,
                    sni_override,
                    &key,
                    &pool_config,
                    Some(connect_timeout),
                    PoolCreateCaller::Request,
                )
                .await?
            };
            tokio::time::timeout(
                connect_timeout,
                self.open_connect_stream(sender, app_host, app_port, hbone_source_identity),
            )
            .await
            .map_err(|_| HbonePoolError::ConnectStream {
                authority: authority_for_host_port(app_host, app_port),
                message: format!(
                    "timed out after {}ms waiting for HBONE CONNECT response",
                    effective_connect_timeout_ms
                ),
            })?
        }
        .await;

        match &dial_result {
            Ok(_) => {
                crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::OutboundDial,
                    true,
                );
            }
            Err(_) => {
                crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::OutboundDial,
                    false,
                );
            }
        }
        dial_result
    }

    /// Open a **bare** HBONE CONNECT byte tunnel to a peer's HBONE listener over
    /// a FRESH SVID-mTLS H2 connection for a WebSocket egress session, carrying
    /// the HBONE protocol marker and the W3C source-identity baggage just like
    /// [`Self::get_tunnel_via`]. The connection is DIALED to `dial_host:hbone_port`
    /// (the peer's pod address + `:15008`/`mesh.hbone_port`); the bare CONNECT
    /// `:authority` is `app_host:app_port` — the destination workload's app
    /// address+port the peer's transparent HBONE relay byte-copies to locally.
    ///
    /// This is the WebSocket analogue of [`Self::get_tunnel_via`] / the raw-TCP
    /// HBONE egress path, NOT an Extended CONNECT. Ambient/Waypoint materialize NO
    /// inbound routes, and the route-miss transparent-relay fallback
    /// (`build_inbound_hbone_relay_proxy`) is gated on a BARE CONNECT
    /// (`is_connect_request` requires `:protocol` to be ABSENT) — so an Extended
    /// CONNECT carrying `:protocol=websocket` to `:15008` would 404 before any WS
    /// handler runs. Instead the caller dials this bare byte tunnel to the app
    /// addr:port and speaks the WebSocket (inner H1 upgrade) THROUGH it: the
    /// relay byte-copies the upgrade to the loopback app, which performs the WS
    /// handshake — no destination-side change.
    ///
    /// Unlike HTTP-family Ambient egress (which multiplexes over the pooled HBONE
    /// connections) this dials its OWN H2 connection carrying exactly ONE CONNECT
    /// stream (1:1, dropped when the WebSocket session closes) — the same model
    /// the Sidecar raw-TCP / Sidecar WebSocket egress paths use. A proxied
    /// WebSocket already opens one dedicated backend connection (its lifetime is
    /// bounded by `DestinationRule.maxConnections` via `BackendConnectionGuard`),
    /// so a per-session H2 connection keeps long-lived WebSocket sessions off the
    /// multiplexed HTTP pool and amortizes the handshake over the session.
    /// SVID rotation is automatic because every new session dials with the
    /// current SVID. The dial PINS `expected_peer`; a missing gateway SVID fails
    /// closed before the dial.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_ws_byte_tunnel(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        hbone_port: u16,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        // CROSS-CLUSTER east-west (issue #2010): `expected_trust_domain` scopes
        // the peer-cert verifier to a single remote trust domain (`expected_peer =
        // None`, since the SNI-passthrough gateway LB-picks the destination) and
        // `sni_override` sets the ClientHello SNI to the service port's alias.
        // Both `None` for the in-cluster byte-tunnel (SNI = dial host, pinned peer).
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        // The ASSERTED SOURCE identity to stamp into the HBONE baggage (the W3C
        // source-identity header the destination's AuthorizationPolicy / telemetry
        // read). For a WS request forwarded from an authenticated mesh peer this
        // is the ORIGINAL workload SPIFFE (`ctx.peer_spiffe_id`), so the remote
        // sees the source workload — not the gateway's own SVID. `None` (the
        // ambient egress default) falls back to the gateway SVID, exactly like the
        // HTTP HBONE path (`get_tunnel_via`).
        asserted_source_identity: Option<&crate::identity::SpiffeId>,
    ) -> Result<H2ConnectTunnel, HbonePoolError> {
        // This is a secured source-side HBONE dial, so it owns the same
        // `outbound_dial` NodeWaypoint ADR phase as `get_tunnel_via` (issue
        // #3334). WebSocket egress dials its own 1:1 connection rather than
        // reusing the pooled HTTP senders, so without this the phase would be
        // blind to every WebSocket session on the topology.
        let (source_identity, _fingerprint) = match self.current_svid_identity_cached() {
            Ok(identity) => identity,
            Err(error) => {
                crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::OutboundDial,
                    false,
                );
                return Err(error);
            }
        };
        let hbone_source_identity = asserted_source_identity.unwrap_or(&source_identity);
        let pool_config = self.pool_config.for_proxy(proxy);
        // DR keepalive override resolved for the destination's APP port, not
        // the transport `hbone_port`.
        let keepalive_override = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|m| m.get(&app_policy_port))
            .and_then(|o| o.tcp_keepalive.as_ref());
        // Each WebSocket-over-HBONE session dials its OWN 1:1 tunnel, and that
        // tunnel's `maxConnections` slot is ALREADY held by the caller: the
        // WebSocket connect loop (`src/proxy/mod.rs`) reserves a session guard
        // on the caller's logical `(backend host, policy port)` lane before this
        // dial and holds it for the whole session. Admitting again here would charge the one
        // socket twice — and at `maxConnections: 1` the dial would refuse
        // itself, making every WebSocket upgrade to a capped mesh destination
        // fail. The session guard is the single owner; do NOT re-admit.
        let dial_result: Result<H2ConnectTunnel, HbonePoolError> = async {
            // Registered like every pooled transport (issue #3859): a 1:1
            // WebSocket bridge never enters the pool map, so pool clearing could
            // not cover it — the registry is what reaches it.
            let transport = dial_h2_connect_sender(
                &self.dns_cache,
                &self.gateway_svid,
                self.crls.load_full(),
                proxy,
                dial_host,
                hbone_port,
                expected_peer,
                expected_trust_domain,
                sni_override,
                &pool_config,
                keepalive_override,
                None,
                // Caller-owned admission (see above).
                None,
                self.trust_registry(),
                MeshTransportKind::Hbone,
                None,
                self.effective_max_header_list_size(),
            )
            .await?;
            let baggage = baggage_header_for_source(hbone_source_identity);
            tokio::time::timeout(
                Duration::from_millis(proxy.backend_connect_timeout_ms),
                open_h2_connect_stream(
                    transport,
                    app_host,
                    app_port,
                    Some(&baggage),
                    Some("hbone"),
                ),
            )
            .await
            .map_err(|_| HbonePoolError::ConnectStream {
                authority: authority_for_host_port(app_host, app_port),
                message: format!(
                    "timed out after {}ms waiting for HBONE WebSocket byte-tunnel CONNECT response",
                    proxy.backend_connect_timeout_ms
                ),
            })?
        }
        .await;

        crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
            crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::OutboundDial,
            dial_result.is_ok(),
        );
        dial_result
    }

    /// Open a datagram-over-HBONE CONNECT tunnel to a peer's HBONE listener over
    /// a FRESH SVID-mTLS H2 connection (F3 §3.3 Stage 4), stamping the `udp`
    /// protocol marker (NOT `hbone`) and the W3C source-identity baggage. The
    /// connection is DIALED to `dial_host:hbone_port` (the peer's pod address +
    /// `:15008`/`mesh.hbone_port`); the CONNECT `:authority` is `app_host:app_port`
    /// — the destination workload's UDP app address+port the peer unframes the
    /// tunnel into a local `UdpSocket` toward. The returned [`H2ConnectTunnel`]
    /// carries length-delimited datagrams (see `crate::proxy::mesh_udp_frame`),
    /// NOT a raw byte stream.
    ///
    /// Like [`Self::get_ws_byte_tunnel`] this dials its OWN H2 connection carrying
    /// exactly ONE CONNECT stream (1:1, dropped when the UDP session ends) rather
    /// than multiplexing over the pooled HBONE connections. A dedicated connection
    /// per UDP session is deliberate: it keeps the wire-visible `udp` marker on a
    /// stream that is unambiguously a datagram tunnel (no risk of a pooled
    /// connection caching a per-connection `hbone`-vs-`udp` verdict by its first
    /// marker), and a captured UDP flow is already a distinct session with its own
    /// lifetime. SVID rotation is automatic (each session dials with the current
    /// SVID). In-cluster dials pin `expected_peer`; cross-cluster dials use the
    /// supplied trust-domain scope and SNI override. A missing gateway SVID fails
    /// closed before the dial. Distinct from [`Self::get_tunnel_via`], which
    /// hardcodes the `hbone` marker on the pooled byte-stream path.
    //
    // Callers: the mesh UDP capture egress datapath (Linux-only, `IP_TRANSPARENT`),
    // the ServiceWaypoint datagram relay's NodeWaypoint hop (issue #8087), and the
    // cross-platform UDP capability probe ([`Self::warmup_datagram_connection_via`]),
    // so this is reachable on every platform.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_datagram_tunnel(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        hbone_port: u16,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        asserted_source: UdpSourceAssertion<'_>,
    ) -> Result<H2ConnectTunnel, HbonePoolError> {
        let (source_identity, _fingerprint) = self.current_svid_identity_cached()?;
        let pool_config = self.pool_config.for_proxy(proxy);
        // Per-port DestinationRule overrides (`portLevelSettings`) are stored on
        // the UDP upstream's `port_overrides` and precomputed onto
        // `dispatch_port_overrides`. Resolve them for the destination's APP port
        // (the DR keying port), NOT the transport `hbone_port`, mirroring the
        // WS byte-tunnel path and the byte-stream inbound relay's
        // `effective_connect_timeout_ms` (codex r5 P2):
        // - `tcpKeepalive` flows into the dial's socket keepalive;
        // - `connectTimeout` bounds the WHOLE dial (TCP + TLS + H2 handshake)
        //   AND the CONNECT-stream response wait.
        let port_override = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|m| m.get(&app_policy_port));
        let keepalive_override = port_override.and_then(|o| o.tcp_keepalive.as_ref());
        let effective_connect_timeout_ms =
            effective_connect_timeout_ms_for_policy_port(proxy, app_policy_port);
        let connect_timeout = Duration::from_millis(effective_connect_timeout_ms);
        let udp_conn_admission = self.conn_admission(proxy, dial_host, app_policy_port);
        // Registered like every pooled transport (issue #3859): a 1:1 datagram
        // bridge never enters the pool map either.
        let transport = dial_h2_connect_sender(
            &self.dns_cache,
            &self.gateway_svid,
            self.crls.load_full(),
            proxy,
            dial_host,
            hbone_port,
            expected_peer,
            expected_trust_domain,
            sni_override,
            &pool_config,
            keepalive_override,
            Some(connect_timeout),
            udp_conn_admission.as_ref(),
            self.trust_registry(),
            MeshTransportKind::Hbone,
            None,
            self.effective_max_header_list_size(),
        )
        .await?;
        let baggage = match asserted_source {
            UdpSourceAssertion::Gateway => baggage_header_for_source(&source_identity),
            UdpSourceAssertion::Principal(principal) => baggage_header_for_source(principal),
            UdpSourceAssertion::Workload(workload) => baggage_header_for_udp_source(workload),
        };
        tokio::time::timeout(
            connect_timeout,
            open_h2_connect_stream(
                transport,
                app_host,
                app_port,
                Some(&baggage),
                Some(crate::modes::mesh::hbone::UDP_PROTOCOL),
            ),
        )
        .await
        .map_err(|_| HbonePoolError::ConnectStream {
            authority: authority_for_host_port(app_host, app_port),
            message: format!(
                "timed out after {}ms waiting for datagram-over-HBONE CONNECT response",
                effective_connect_timeout_ms
            ),
        })?
    }

    /// Capability probe for a UDP egress target: open a `udp`-marked
    /// datagram-over-HBONE CONNECT exactly as [`Self::get_datagram_tunnel`]
    /// would, then DROP the tunnel. A UDP egress target's destination relay
    /// branches on the `udp` marker (`is_udp_hbone_connect`) and unframes the
    /// stream into a local `UdpSocket`; probing it with the byte-stream
    /// [`Self::warmup_connection_via`] (which stamps the `hbone` marker) hits the
    /// WRONG relay on the destination — the byte-stream path that TCP-connects
    /// to the app port — so the probe must carry the SAME `udp` marker the
    /// dispatch datapath uses, or it would prove the wrong capability (codex r1
    /// P1). Like the dispatch path this dials its OWN H2 connection (no pooled
    /// `hbone`-vs-`udp` marker ambiguity); the connection is dropped with the
    /// tunnel when the probe returns. Because it joins no creation slot, no
    /// live request can wait on this probe's dial or inherit its failure
    /// (issue #6032).
    #[allow(clippy::too_many_arguments)]
    pub async fn warmup_datagram_connection_via(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
    ) -> Result<(), HbonePoolError> {
        let _tunnel = self
            .get_datagram_tunnel(
                proxy,
                dial_host,
                hbone_port,
                app_host,
                app_port,
                app_policy_port,
                expected_peer,
                None,
                None,
                UdpSourceAssertion::Gateway,
            )
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn get_or_create_sender(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        // CROSS-CLUSTER scope, threaded into the dial. `None`/`None` in-cluster.
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        key: &str,
        pool_config: &PoolConfig,
        connect_timeout_override: Option<Duration>,
        caller: PoolCreateCaller,
    ) -> Result<MeshH2Transport, HbonePoolError> {
        self.maybe_prune_idle_entries();
        let max_entries = pool_config.http2_connections_per_host.max(1);
        let effective_connect_timeout_ms = connect_timeout_override
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(proxy.backend_connect_timeout_ms);
        let connect_timeout = Duration::from_millis(effective_connect_timeout_ms);
        match self.cached_sender(key) {
            HboneCheckout::Available {
                transport,
                live_connections,
                active_streams,
            } => {
                if live_connections < max_entries
                    && active_streams >= HBONE_GROWTH_ACTIVE_STREAMS_PER_CONNECTION
                    && let Some(grown) = self
                        .try_grow_sender(
                            proxy,
                            dial_host,
                            app_host,
                            app_port,
                            app_policy_port,
                            hbone_port,
                            expected_peer,
                            expected_trust_domain,
                            sni_override,
                            key,
                            pool_config,
                            max_entries,
                            connect_timeout,
                        )
                        .await
                {
                    return Ok(grown);
                }
                return Ok(transport);
            }
            HboneCheckout::Saturated {
                transport,
                live_connections,
            } if live_connections >= max_entries => {
                // Every connection is at the peer's stream cap and the key is
                // at its configured width: queue on the least-loaded one. h2
                // parks the CONNECT pending-open until a sibling stream closes,
                // bounded by the caller's connect timeout, so a burst above
                // `cap × width` drains instead of failing outright.
                debug!(
                    dial_host,
                    app_host,
                    app_port,
                    hbone_port,
                    connections = live_connections,
                    max_connections = max_entries,
                    peer_max_streams = transport.load.peer_max_streams(),
                    "Every pooled HBONE HTTP/2 connection is at the peer's stream cap; queueing on the least-loaded one"
                );
                return Ok(transport);
            }
            // Saturated with room to widen, or no connection at all: dial one,
            // coalescing with every other caller that reached the same
            // conclusion for this key.
            HboneCheckout::Saturated { .. } | HboneCheckout::Empty => {}
        }

        let creation_started = Instant::now();
        let authority = authority_for_host_port(app_host, app_port);
        let creation_slot = self.creation_slot(key);
        // Join the cohort BEFORE awaiting the lock: subscribing is what scopes
        // this caller to the attempt that is in flight right now, so it can be
        // released by that attempt's failure instead of repeating the dial
        // (issue #5046). Every waiter keeps its OWN `connect_timeout` here.
        let cohort = creation_slot.join();
        let joined = tokio::time::timeout(connect_timeout, cohort.wait()).await;
        let mut creation_lease = match joined {
            Ok(SharedCreationRole::Creator(lease)) => lease,
            Ok(SharedCreationRole::Failed(shared)) => return Err(shared.clone_for_broadcast()),
            Err(_) => {
                return Err(HbonePoolError::ConnectStream {
                    authority: authority.clone(),
                    message: format!(
                        "timed out after {}ms waiting to coalesce HBONE HTTP/2 sender creation",
                        effective_connect_timeout_ms
                    ),
                });
            }
        };
        // Double-check under the creation lock: a coalesced waiter may find the
        // creator's connection already inserted, or the width filled meanwhile.
        match self.cached_sender(key) {
            HboneCheckout::Available { transport, .. } => return Ok(transport),
            HboneCheckout::Saturated {
                transport,
                live_connections,
            } if live_connections >= max_entries => return Ok(transport),
            HboneCheckout::Saturated { .. } | HboneCheckout::Empty => {}
        }

        // A concurrent creator for this key failed while this caller was queued
        // for the creation lock: adopt that cohort's typed outcome instead of
        // repeating the same dial (issue #5046). Checked AFTER the cache
        // re-check above so a usable connection always wins over a shared
        // failure, and before any budget is spent on a dial.
        if let Some(shared) = creation_lease.take_broadcast_failure() {
            return Err(shared.clone_for_broadcast());
        }

        self.dial_and_publish(
            Some(&creation_lease),
            caller,
            proxy,
            dial_host,
            app_host,
            app_port,
            app_policy_port,
            hbone_port,
            expected_peer,
            expected_trust_domain,
            sni_override,
            key,
            pool_config,
            creation_started,
            connect_timeout,
            effective_connect_timeout_ms,
        )
        .await
    }

    fn creation_slot(&self, key: &str) -> Arc<HboneCreationSlot> {
        self.creation_locks
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(HboneCreationSlot::new()))
            .clone()
    }

    /// Add one physical connection to a key that already has a usable one
    /// (issue #5465). Returns the new transport, or `None` whenever growth is
    /// not possible right now — the caller then opens its tunnel on the
    /// connection it already selected. Never waits for the creation lock: a
    /// cold dial or another grower in flight means "not now", not "queue".
    #[allow(clippy::too_many_arguments)]
    async fn try_grow_sender(
        &self,
        proxy: &Proxy,
        dial_host: &str,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        key: &str,
        pool_config: &PoolConfig,
        max_entries: usize,
        connect_timeout: Duration,
    ) -> Option<MeshH2Transport> {
        if self
            .growth_backoff_until
            .get(key)
            .is_some_and(|until| *until.value() > unix_secs())
        {
            return None;
        }
        let creation_slot = self.creation_slot(key);
        let creation_lease = creation_slot.try_claim()?;
        // Re-check under the lock: a grower that failed between the read above
        // and this claim has published its backoff before releasing the lease,
        // and another grower may have widened the key (or a prune may have
        // narrowed it) since the fast-path read.
        if self
            .growth_backoff_until
            .get(key)
            .is_some_and(|until| *until.value() > unix_secs())
        {
            return None;
        }
        let live_connections = self
            .entries
            .get(key)
            .map(|entries| entries.value().len())
            .unwrap_or(0);
        if live_connections >= max_entries {
            return None;
        }
        let effective_connect_timeout_ms = connect_timeout.as_millis().min(u64::MAX as u128) as u64;
        let dialed = self
            .dial_and_publish(
                None,
                PoolCreateCaller::Request,
                proxy,
                dial_host,
                app_host,
                app_port,
                app_policy_port,
                hbone_port,
                expected_peer,
                expected_trust_domain,
                sni_override,
                key,
                pool_config,
                Instant::now(),
                connect_timeout,
                effective_connect_timeout_ms,
            )
            .await;
        let grown = match dialed {
            Ok(transport) => {
                debug!(
                    dial_host,
                    app_host,
                    app_port,
                    hbone_port,
                    connections = live_connections + 1,
                    max_connections = max_entries,
                    "Widened gateway HBONE HTTP/2 pool under load"
                );
                Some(transport)
            }
            Err(err) => {
                // Measured from the failure, not the dial start, so a dial
                // that used its whole connect timeout still backs off the full
                // window. Recorded before the lock is released, and re-checked
                // after every claim, so once a dial has failed no other caller
                // starts a second one for the key in between. A dial whose
                // future is dropped (cancellation) records no backoff.
                self.growth_backoff_until
                    .insert(key.to_string(), unix_secs() + HBONE_GROWTH_BACKOFF_SECS);
                debug!(
                    dial_host,
                    app_host,
                    app_port,
                    hbone_port,
                    error = %err,
                    "HBONE pool growth dial failed; continuing on existing connections"
                );
                None
            }
        };
        drop(creation_lease);
        grown
    }

    /// Dial one physical connection for `key` while holding its creation lock,
    /// then pool it if the TLS material it was built from is still current.
    /// `cohort` is the cold path's lease, whose waiters receive a dial failure
    /// (issue #5046); growth passes `None` because nobody is queued behind it.
    /// A [`PoolCreateCaller::CapabilityProbe`] dial never publishes its
    /// failure: the probe's connect budget is capped, so the cohort re-elects
    /// and each waiter dials under its own budget (issue #6032).
    #[allow(clippy::too_many_arguments)]
    async fn dial_and_publish(
        &self,
        cohort: Option<&crate::pool::SharedCreationLease<'_, Arc<HbonePoolError>>>,
        caller: PoolCreateCaller,
        proxy: &Proxy,
        dial_host: &str,
        app_host: &str,
        app_port: u16,
        app_policy_port: u16,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        key: &str,
        pool_config: &PoolConfig,
        creation_started: Instant,
        connect_timeout: Duration,
        effective_connect_timeout_ms: u64,
    ) -> Result<MeshH2Transport, HbonePoolError> {
        let authority = authority_for_host_port(app_host, app_port);
        let remaining = match crate::pool::remaining_connect_timeout(
            creation_started,
            connect_timeout,
        ) {
            Some(remaining) => remaining,
            None => {
                return Err(HbonePoolError::ConnectStream {
                    authority: authority.clone(),
                    message: format!(
                        "timed out after {}ms waiting for coalesced HBONE HTTP/2 sender creation",
                        effective_connect_timeout_ms
                    ),
                });
            }
        };
        // Snapshot the SVID and CRL slots before dialing: the SPIFFE TLS
        // resolver/verifier use these snapshots for the handshake, so an
        // unchanged slot across the dial proves the session was built from the
        // material that is still current when it is pooled.
        let svid_slot_before_dial = self.gateway_svid.load_full();
        let crls_before_dial = self.crls.load_full();
        // Resolve the DR `connectionPool.tcp.tcpKeepalive` per-port override for
        // the destination's APP port (`target_port`), NOT the transport
        // `hbone_port` (always `:15008`). Falls back to the global pool
        // keepalive inside the dialer when absent.
        let keepalive_override = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|m| m.get(&app_policy_port))
            .and_then(|o| o.tcp_keepalive.as_ref());
        let pooled_conn_admission = self.conn_admission(proxy, dial_host, app_policy_port);
        let transport = match tokio::time::timeout(
            remaining,
            self.create_sender(
                proxy,
                dial_host,
                hbone_port,
                expected_peer,
                expected_trust_domain,
                sni_override,
                pool_config,
                keepalive_override,
                Some(remaining),
                crls_before_dial.clone(),
                pooled_conn_admission.as_ref(),
                key,
            ),
        )
        .await
        {
            Ok(Ok(transport)) => {
                crate::runtime_metrics::global_ref()
                    .record_pool_handshake(crate::runtime_metrics::PoolKind::Hbone);
                transport
            }
            Ok(Err(err)) => {
                crate::runtime_metrics::global_ref()
                    .record_pool_failure(crate::runtime_metrics::PoolKind::Hbone);
                // Release the whole cohort on this one physical dial: every
                // caller that joined while it was in flight gets the same typed
                // outcome rather than taking the lock and repeating it (issue
                // #5046). Published while the lock is still held, so no waiter
                // can slip past the broadcast. `record_pool_failure` stays on
                // the creator alone — one physical dial, one pool failure —
                // while each waiter still reports its own logical outcome.
                //
                // A capability probe's failure is NOT published, whether the
                // peer failed or the probe's capped budget expired inside the
                // dial (`ConnectTimeout`): connect timeout is not part of the
                // pool key, so a live request may have joined this dial with a
                // longer budget. Dropping the lease re-elects the next waiter
                // as a fresh creator under its own deadline (issue #6032).
                if let Some(cohort) = cohort
                    && caller == PoolCreateCaller::Request
                {
                    cohort.publish_failure(Arc::new(err.clone_for_broadcast()));
                }
                return Err(err);
            }
            Err(_) => {
                crate::runtime_metrics::global_ref()
                    .record_pool_failure(crate::runtime_metrics::PoolKind::Hbone);
                // Deliberately NOT broadcast: this is the CREATOR's own connect
                // budget expiring, not evidence about the peer. A waiter may
                // have a longer deadline (per-port `connect_timeout_ms`
                // overrides are not part of the pool key), and #5046 requires
                // each waiter's original deadline to survive — so the lease
                // drops without publishing and the next waiter is elected as a
                // fresh creator with its own remaining budget.
                return Err(HbonePoolError::ConnectStream {
                    authority,
                    message: format!(
                        "timed out after {}ms creating coalesced HBONE HTTP/2 sender",
                        effective_connect_timeout_ms
                    ),
                });
            }
        };
        // An SVID rotation or CRL reload drain may have fired while this dial was in
        // flight: pooling the sender under a retired-fingerprint key would
        // resurrect it AFTER its one-shot drain already ran, leaving an
        // old-identity session alive until idle pruning (forever with
        // `idle_timeout_seconds=0`). Serve the triggering request on the
        // connection, but only pool it while (a) the slot is unchanged across
        // the dial — catches same-leaf trust-bundle rotations the fingerprint
        // cannot see — (b) the CRL slot is unchanged across the dial, and (c)
        // the key's fingerprint is still the current one
        // — catches rotations between key construction and the slot snapshot.
        // Pre-drain inserts under a retired-but-undrained key are also
        // skipped, which merely costs those stragglers pooling during the
        // drain window.
        let svid_slot_unchanged =
            Arc::ptr_eq(&svid_slot_before_dial, &self.gateway_svid.load_full());
        let crls_unchanged = Arc::ptr_eq(&crls_before_dial, &self.crls.load_full());
        let key_fingerprint_is_current = self
            .current_svid_identity_cached()
            .ok()
            .is_some_and(|(_, current)| hbone_key_svid_fingerprint(key) == Some(current.as_ref()));
        // A gateway trust withdrawal that landed between registration and here
        // already retired this transport. Registration is the fence for the
        // common case, but the window between `register` releasing the fence and
        // this insert is real, so re-check and fail closed: the connection is
        // neither pooled nor served (issue #3859).
        if transport.is_retired() {
            return Err(HbonePoolError::TrustWithdrawn);
        }
        if transport.keepalive_failed() {
            // Keepalive already tore this dial down; serve without pooling so
            // the next request redials (issue #4162).
            return Ok(transport);
        }
        if !svid_slot_unchanged || !crls_unchanged || !key_fingerprint_is_current {
            debug!(
                dial_host,
                app_host,
                app_port,
                hbone_port,
                "HBONE HTTP/2 connection completed under rotated TLS material; serving without pooling"
            );
            return Ok(transport);
        }
        self.entries
            .entry(key.to_string())
            .and_modify(|entries| {
                record_hbone_evictions(prune_pool_entries(entries));
                entries.push(HbonePoolEntry::new(
                    transport.clone(),
                    pool_config.idle_timeout_seconds,
                ));
                let max_entries = pool_config.http2_connections_per_host.max(1);
                if entries.len() > max_entries {
                    let overflow = entries.len() - max_entries;
                    entries.drain(0..overflow);
                    record_hbone_evictions(overflow);
                }
            })
            .or_insert_with(|| {
                vec![HbonePoolEntry::new(
                    transport.clone(),
                    pool_config.idle_timeout_seconds,
                )]
            });
        // Keepalive may have failed between the check above and insert, or
        // between insert and this recheck. Evict by gate identity so a newer
        // replacement under the same key is not removed (issue #4162).
        if transport.keepalive_failed() {
            evict_hbone_entry_for_gate(
                &self.entries,
                key,
                &transport.gate,
                crate::runtime_metrics::PoolKind::Hbone,
            );
        }
        debug!(
            dial_host,
            app_host, app_port, hbone_port, "Created gateway HBONE HTTP/2 connection"
        );
        Ok(transport)
    }

    /// Exclusive-lock checkout: prune dead, retired, keepalive-failed and
    /// idle-expired entries, then pick the least-loaded live connection with
    /// room under its peer's stream cap (issue #5465).
    fn cached_sender(&self, key: &str) -> HboneCheckout {
        let Some(mut entries) = self.entries.get_mut(key) else {
            return HboneCheckout::Empty;
        };
        record_hbone_evictions(prune_pool_entries(&mut entries));
        let now = unix_secs();
        let selection = select_least_loaded(&entries, now);
        if let Some((index, active_streams)) = selection.chosen {
            let entry = &entries[index];
            entry.last_used_at.store(now, Ordering::Relaxed);
            return HboneCheckout::Available {
                transport: entry.transport.clone(),
                live_connections: selection.live,
                active_streams,
            };
        }
        match selection.least_loaded {
            Some((index, _)) => {
                let entry = &entries[index];
                entry.last_used_at.store(now, Ordering::Relaxed);
                HboneCheckout::Saturated {
                    transport: entry.transport.clone(),
                    live_connections: selection.live,
                }
            }
            None => HboneCheckout::Empty,
        }
    }

    /// Shared-lock fast path: pick the least-loaded live connection with room
    /// under its peer's stream cap and refresh its `last_used_at` via a relaxed
    /// atomic store, avoiding the exclusive shard write lock that
    /// `cached_sender` holds during prune + scan + clone. Refreshing recency
    /// here keeps a connection served only by this path from being pruned as
    /// idle. Expired entries are skipped (not removed); a dead sender, a
    /// saturated key and an empty key all fall through to the write path.
    fn try_cached_sender_read(&self, key: &str) -> Option<HboneFastCheckout> {
        let entries = self.entries.get(key)?;
        let now = unix_secs();
        let selection = select_least_loaded(entries.value(), now);
        let (index, active_streams) = selection.chosen?;
        let entry = &entries.value()[index];
        // One liveness probe, for the chosen connection only: a closed sender
        // reports `Err` here and is removed by the write path.
        let transport = entry.transport.clone();
        match transport.sender.ready().now_or_never() {
            Some(Ok(sender)) => {
                // Refresh recency on the shared-lock fast path so a busy
                // connection is not pruned as idle. This is the whole point
                // of this path existing: avoid the exclusive write lock.
                entry.last_used_at.store(now, Ordering::Relaxed);
                Some(HboneFastCheckout {
                    transport: MeshH2Transport {
                        sender,
                        gate: transport.gate,
                        load: transport.load,
                        credential_not_after: transport.credential_not_after,
                    },
                    live_connections: selection.live,
                    active_streams,
                })
            }
            _ => None,
        }
    }

    fn maybe_prune_idle_entries(&self) {
        let now = unix_secs();
        let interval = idle_prune_interval_secs(&self.pool_config);
        let last = self.last_idle_prune_unix_secs.load(Ordering::Relaxed);
        if now.saturating_sub(last) < interval {
            return;
        }
        if self
            .last_idle_prune_unix_secs
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        self.entries.retain(|_, entries| {
            record_hbone_evictions(prune_pool_entries(entries));
            !entries.is_empty()
        });
        self.creation_locks.retain(|key, lock| {
            self.entries.contains_key(key.as_str()) || Arc::strong_count(lock) > 1
        });
        self.growth_backoff_until.retain(|_, until| *until > now);
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_sender(
        &self,
        proxy: &Proxy,
        target_host: &str,
        hbone_port: u16,
        expected_peer: Option<&crate::identity::SpiffeId>,
        // CROSS-CLUSTER scope: `expected_trust_domain` scopes the verifier and
        // `sni_override` sets the outer-TLS SNI. `None`/`None` for every
        // in-cluster pooled dial (the pinned peer constrains the domain; SNI =
        // dial host). These are part of the pool key (the byte-stream path is
        // pooled), so a cross-cluster session is never shared with an in-cluster
        // one to the same `(host, port)`.
        expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
        sni_override: Option<&str>,
        pool_config: &PoolConfig,
        keepalive_override: Option<&crate::config::types::TcpKeepaliveCfg>,
        connect_timeout_override: Option<Duration>,
        crls: crate::tls::CrlList,
        conn_admission: Option<&crate::backend_conn_limit::PooledConnectionAdmission<'_>>,
        pool_key: &str,
    ) -> Result<MeshH2Transport, HbonePoolError> {
        // The raw-`h2` dial over SVID-mTLS is the transport primitive shared
        // with the Sidecar mesh-mTLS raw-TCP egress path; only the dial port
        // (`:15008` here) and the CONNECT request differ. `keepalive_override`
        // is resolved by the caller for the destination's app port (the DR
        // keying port), not this transport `hbone_port`.
        dial_h2_connect_sender(
            &self.dns_cache,
            &self.gateway_svid,
            crls,
            proxy,
            target_host,
            hbone_port,
            expected_peer,
            expected_trust_domain,
            sni_override,
            pool_config,
            keepalive_override,
            connect_timeout_override,
            conn_admission,
            self.trust_registry(),
            MeshTransportKind::Hbone,
            Some(HboneKeepalivePoolHandle::new(
                Arc::clone(&self.entries),
                pool_key.to_string(),
                crate::runtime_metrics::PoolKind::Hbone,
            )),
            self.effective_max_header_list_size(),
        )
        .await
    }

    async fn open_connect_stream(
        &self,
        transport: MeshH2Transport,
        target_host: &str,
        target_port: u16,
        source_identity: &crate::identity::SpiffeId,
    ) -> Result<H2ConnectTunnel, HbonePoolError> {
        // HBONE stamps the `hbone` protocol marker and a W3C baggage header
        // carrying the source workload identity; the shared opener handles the
        // rest of the CONNECT exchange.
        let baggage = baggage_header_for_source(source_identity);
        open_h2_connect_stream(
            transport,
            target_host,
            target_port,
            Some(&baggage),
            Some("hbone"),
        )
        .await
    }
}

/// A bidirectional byte tunnel over one HTTP/2 CONNECT stream.
///
/// This is the transport primitive shared by every mesh CONNECT tunnel,
/// regardless of topology: HBONE (Ambient/Waypoint, `:15008`, with the
/// `x-ferrum-mesh-protocol: hbone` marker) and Sidecar SVID-mTLS raw-TCP
/// egress (`:15006`, a bare CONNECT). Both ride raw `h2` streams; the only
/// wire difference is the dial port and the optional marker/baggage on the
/// CONNECT request (see [`open_h2_connect_stream`]).
pub struct H2ConnectTunnel {
    recv_stream: RecvStream,
    send_stream: SendStream<Bytes>,
    read_buf: Bytes,
    write_closed: bool,
    write_reservation: usize,
    /// Retirement gate of the HTTP/2 transport this stream rides (issue #3859).
    ///
    /// The tunnel owns its `RecvStream`/`SendStream` directly, so a pool drain
    /// cannot reach it once it has been handed to a relay. Carrying the gate is
    /// what makes an already-issued tunnel reachable by a trust withdrawal: both
    /// poll halves consult it, so the relay stops forwarding on its very next
    /// poll instead of waiting for the socket close to propagate through h2.
    gate: MeshTransportGate,
    /// Keeps this stream counted against its connection's measured load for
    /// exactly as long as the tunnel exists (issue #5465).
    _stream_lease: HboneStreamLease,
    /// Whether the destination advertised the receiver-side admission fence on
    /// this CONNECT's `200` (issue #5042 step 2).
    ///
    /// A capability advertisement, never an authorization: the ONLY thing the
    /// source may do with it is keep the application connection it runs inside
    /// this tunnel alive across requests. `false` — an absent header, an
    /// unrecognized value, or a tunnel this pool opened for a transport with no
    /// inner application connection at all — keeps today's per-request
    /// behaviour.
    reuse_advertised: bool,
}

impl H2ConnectTunnel {
    /// Whether the destination advertised the receiver-side admission fence on
    /// this CONNECT's `200` (issue #5042 step 2), which is what makes
    /// source-side reuse of the inner application connection admissible.
    ///
    /// Never consult this for anything else. It grants no authorization, and a
    /// peer that lies about it gains nothing beyond what holding one long-lived
    /// tunnel open would already give it.
    pub fn peer_advertises_inner_reuse(&self) -> bool {
        self.reuse_advertised
    }

    /// The SPIFFE ID the peer proved in the handshake of the HTTP/2 connection
    /// this tunnel rides (issue #8094). `None` when that connection has no
    /// verified peer certificate (a Unix h2c carrier).
    #[inline]
    pub fn verified_peer_spiffe_id(&self) -> Option<&Arc<str>> {
        self.gate.verified_peer_spiffe_id()
    }
}

impl AsyncRead for H2ConnectTunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // One relaxed atomic load; no lock, no allocation. Checked before the
        // `dst.remaining() == 0` shortcut so a retired tunnel reports the
        // failure even on a zero-length read.
        if self.gate.is_retired() {
            return Poll::Ready(Err(self.gate.retired_io_error()));
        }
        if self.gate.keepalive_failed() {
            return Poll::Ready(Err(self.gate.keepalive_io_error()));
        }
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_buf.is_empty() {
                let to_copy = self.read_buf.len().min(dst.remaining());
                if let Err(e) = self.recv_stream.flow_control().release_capacity(to_copy) {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                dst.put_slice(&self.read_buf[..to_copy]);
                self.read_buf.advance(to_copy);
                return Poll::Ready(Ok(()));
            }

            match self.recv_stream.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_buf = chunk;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        e.to_string(),
                    )));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2ConnectTunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.gate.is_retired() {
            return Poll::Ready(Err(self.gate.retired_io_error()));
        }
        if self.gate.keepalive_failed() {
            return Poll::Ready(Err(self.gate.keepalive_io_error()));
        }
        if self.write_closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HBONE tunnel write half already closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_reservation == 0 {
            let desired = buf.len().min(MAX_HBONE_WRITE_CHUNK);
            self.send_stream.reserve_capacity(desired);
            self.write_reservation = desired;
        }

        match self.send_stream.poll_capacity(cx) {
            Poll::Ready(Some(Ok(capacity))) if capacity > 0 => {
                let to_write = capacity.min(self.write_reservation).min(buf.len());
                self.send_stream
                    .send_data(Bytes::copy_from_slice(&buf[..to_write]), false)
                    .map_err(|e| {
                        std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string())
                    })?;
                self.write_reservation = self.write_reservation.saturating_sub(to_write);
                Poll::Ready(Ok(to_write))
            }
            Poll::Ready(Some(Ok(_))) | Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HBONE tunnel write half closed",
            ))),
        }
    }

    // h2 send_data queues into the connection driver which flushes to
    // TCP independently; no explicit flush API on SendStream.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // A retired tunnel has no orderly half-close to perform: the transport
        // is being torn down, so report completion rather than pushing an
        // END_STREAM onto a stream whose connection is closing. Dropping the
        // tunnel afterwards resets the stream through h2's own teardown.
        if self.gate.is_retired() {
            self.write_closed = true;
            return Poll::Ready(Ok(()));
        }
        if self.gate.keepalive_failed() {
            self.write_closed = true;
            return Poll::Ready(Ok(()));
        }
        if !self.write_closed {
            self.send_stream
                .send_data(Bytes::new(), true)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Unpin for H2ConnectTunnel {}

/// Dial a fresh raw-`h2` client connection to `target_host:dial_port` over an
/// SVID-mTLS session (ALPN `h2`), pinned to `expected_peer` when present, and
/// complete the HTTP/2 handshake. Shared by the HBONE pool (dialing the peer's
/// `:15008`) and the Sidecar mesh-mTLS raw-TCP egress path (dialing the peer's
/// `:15006`) — the transport is identical at this layer; only the dial port and
/// the CONNECT request itself differ (see [`open_h2_connect_stream`]). The whole
/// dial (DNS + TCP + TLS + H2 handshake) is bounded by
/// `proxy.backend_connect_timeout_ms`. Advertising `h2` only lets a peer reject
/// non-mesh clients at ALPN; pinning the peer identity means a same-trust-domain
/// workload at a reused pod IP cannot impersonate the destination.
///
/// `keepalive_override` carries the DestinationRule `connectionPool.tcp.tcpKeepalive`
/// resolved by the caller for the destination's APP/service port (NOT this
/// transport `dial_port`, which is always `:15008`/`:15006`). When `Some` it is
/// applied with full time/interval/probes; otherwise the connection falls back
/// to the global pool keepalive. NOTE: keepalive is NOT in the pool key
/// (forbidden by `.claude/rules/proxy-protocols.md`), and HBONE / mesh-mTLS
/// pool connections are shared across dispatchers, so the first dispatcher to
/// materialize the connection wins (same first-materializer tradeoff as
/// `idleTimeout` / `maxRequestsPerConnection`). WebSocket-over-HBONE /
/// -mesh-mTLS rides this same dialer (`get_ws_byte_tunnel` /
/// `open_ws_connect_tunnel`), so it inherits the resolved keepalive too.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_h2_connect_sender(
    dns_cache: &DnsCache,
    gateway_svid: &SharedSvidBundle,
    crls: crate::tls::CrlList,
    proxy: &Proxy,
    target_host: &str,
    dial_port: u16,
    expected_peer: Option<&crate::identity::SpiffeId>,
    // Scopes the server-cert verifier to a single remote trust domain for the
    // CROSS-CLUSTER east-west path (`expected_peer = None`, the SNI-passthrough
    // gateway LB-picks the destination so no pod SPIFFE can be pinned, but the
    // server SVID MUST be in exactly this trust domain). `None` for every
    // in-cluster dial (the pinned peer already constrains the domain), matching
    // the prior hardcoded `None`.
    expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
    // Overrides the ClientHello SNI when `Some` (CROSS-CLUSTER: the destination
    // service port's alias, so the remote east-west gateway's SNI passthrough routes to
    // a destination terminator). `None` keeps the current behavior — SNI = the
    // dial host `target_host` — so the in-cluster HBONE / raw-TCP / UDP /
    // WebSocket-over-HBONE callers are byte-identical.
    sni_override: Option<&str>,
    pool_config: &PoolConfig,
    keepalive_override: Option<&crate::config::types::TcpKeepaliveCfg>,
    // Per-port DestinationRule `connectTimeout` override (resolved by the caller
    // for the destination APP port, the DR keying port — NOT the transport dial
    // port). `None` keeps the proxy-level `backend_connect_timeout_ms`. Bounds
    // the WHOLE dial (TCP + TLS + H2 handshake), mirroring the byte-stream
    // inbound relay's `effective_connect_timeout_ms` (codex r5 P2).
    connect_timeout_override: Option<Duration>,
    // DestinationRule `connectionPool.tcp.maxConnections` admission lane for the
    // destination's APP/service policy port (again NOT the transport dial port).
    // `None` means the destination carries no cap and the dial proceeds
    // unconditionally. When `Some`, one physical-connection slot is reserved
    // before dialing and handed to the spawned H2 connection driver, so it is
    // released exactly when this tunnel connection closes — idle prune, pool
    // drain, SVID rotation drain on reload/update/delete, or shutdown. Reuse of
    // a pooled tunnel takes no slot, so any number of multiplexed CONNECT
    // streams ride one admitted connection.
    conn_admission: Option<&crate::backend_conn_limit::PooledConnectionAdmission<'_>>,
    // Gateway trust ownership registry (issue #3859). `Some` in every
    // `ProxyState`-backed path; `None` only for focused tests and standalone
    // callers, where no trust publication path exists either. `kind` is the
    // closed transport class the retirement metrics label by.
    trust_registry: Option<&Arc<MeshTrustRegistry>>,
    kind: MeshTransportKind,
    // Pooled HBONE only (issue #4162): identity-safe eviction handle so a
    // keepalive failure removes *this* transport and not a newer replacement
    // under the same key. `None` for 1:1 WS/datagram and mesh-mTLS CONNECT.
    keepalive_pool: Option<HboneKeepalivePoolHandle>,
    // Receive-side `SETTINGS_MAX_HEADER_LIST_SIZE` advertised on the h2
    // handshake, bounding the response header block the peer may push back.
    // Callers without an operator policy pass
    // [`HBONE_DEFAULT_MAX_HEADER_LIST_SIZE`] (hyper's own 16 KiB), never `h2`'s
    // 16 MiB default.
    max_header_list_size: u32,
) -> Result<MeshH2Transport, HbonePoolError> {
    // Stamp the accepted trust generation BEFORE dialing. If a withdrawal
    // publishes a new generation while this dial is in flight, registration
    // below refuses the ticket and the connection is dropped instead of being
    // pooled or returned — that is the creation race, closed.
    let admission_ticket = trust_registry.map(|registry| registry.admission_ticket());
    let trust_registry = trust_registry.cloned();
    let conn_slot = match conn_admission {
        Some(admission) => match admission.acquire() {
            Ok(slot) => Some(slot),
            Err(limit) => {
                return Err(HbonePoolError::MaxConnectionsExceeded {
                    host: admission.host().to_string(),
                    port: admission.policy_port(),
                    current: limit.current,
                    cap: limit.cap,
                });
            }
        },
        None => None,
    };
    let candidates = dns_cache
        .resolve_candidates(
            target_host,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await
        .map_err(|e| HbonePoolError::DnsLookup {
            host: target_host.to_string(),
            message: e.to_string(),
            egress_policy_denied: crate::dns::is_egress_policy_denial(&e),
        })?;
    let effective_connect_timeout_ms = connect_timeout_override
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(proxy.backend_connect_timeout_ms);
    let connect_timeout = Duration::from_millis(effective_connect_timeout_ms);

    // `dial_h2_connect_sender` backs in-cluster HBONE egress (any-federated when
    // the operator target carries no pin, else pinned), the PINNED Sidecar
    // mesh-mTLS CONNECT tunnels (raw-TCP / UDP / WebSocket egress, all
    // `expected_peer = Some`), AND the CROSS-CLUSTER Ambient HBONE east-west path
    // (`expected_peer = None`, `expected_trust_domain = Some(remote TD)`,
    // `sni_override = Some(port alias)`). For the in-cluster callers both
    // `expected_trust_domain` and `sni_override` are `None` so behavior is
    // unchanged.
    // The verifier also refuses a chain once an enforced CRL passes its
    // `nextUpdate` (issue #7537): a pooled session must stop serving new
    // streams then too, so the expiry of every CRL that could be enforced for
    // the peer chain bounds the carrier (issue #8054).
    let crl_index = crl_deadline_index(&crls);
    let dial_started_unix_secs = unix_secs();
    let tls_config = build_spiffe_outbound_config(
        gateway_svid.clone(),
        expected_peer.cloned(),
        expected_trust_domain.cloned(),
        vec![b"h2".to_vec()],
        crls,
    )?;
    let connector = TlsConnector::from(tls_config);
    // SNI = the `sni_override` when present (cross-cluster: the destination
    // service port's alias the remote east-west gateway routes passthrough on), else the
    // dial host (every in-cluster path — byte-identical to the prior hardcode).
    let sni_host = sni_override.unwrap_or(target_host);
    let server_name =
        rustls::pki_types::ServerName::try_from(sni_host.to_string()).map_err(|e| {
            HbonePoolError::InvalidServerName {
                host: sni_host.to_string(),
                message: e.to_string(),
            }
        })?;
    // The gateway leaf this handshake presents bounds the session's
    // credential lifetime as much as the peer's does (issue #7537). Cold path:
    // one DER parse per dial.
    let gateway_not_after = {
        let snapshot = gateway_svid.load_full();
        snapshot
            .as_ref()
            .as_ref()
            .and_then(|bundle| bundle.cert_chain_der.first())
            .map(|leaf| leaf_not_after_unix_secs(leaf.as_slice()))
            .unwrap_or(0)
    };

    crate::dns::connect_candidates(&candidates, dial_port, connect_timeout, |sock_addr| {
        let connector = connector.clone();
        let server_name = server_name.clone();
        // One reservation, cloned per DNS candidate: a failed attempt drops its
        // clone, so only an established tunnel keeps the slot.
        let conn_slot = conn_slot.clone();
        let trust_registry = trust_registry.clone();
        let keepalive_pool = keepalive_pool.clone();
        let crl_index = Arc::clone(&crl_index);
        async move {
            let tcp = crate::socket_opts::connect_with_socket_opts(sock_addr)
                .await
                .map_err(|source| HbonePoolError::Connect {
                    addr: sock_addr.to_string(),
                    source,
                })?;
            let _ = tcp.set_nodelay(true);
            crate::socket_opts::apply_pooled_tcp_keepalive(
                "hbone_pool",
                &tcp,
                keepalive_override,
                pool_config.enable_http_keep_alive,
                pool_config.tcp_keepalive_seconds,
            );

            let mut tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|source| HbonePoolError::TlsHandshake {
                    host: target_host.to_string(),
                    source,
                })?;
            crate::tls::raise_http_write_buffer_limit(tls_stream.get_mut().1);
            if !matches!(tls_stream.get_ref().1.alpn_protocol(), Some(b"h2")) {
                return Err(HbonePoolError::TlsHandshake {
                    host: target_host.to_string(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "peer did not negotiate ALPN h2",
                    ),
                });
            }
            // The verified peer leaf's `notAfter`, folded with the gateway's
            // own and the peer chain's CRLs: past it the pools never hand this
            // connection out again.
            let peer_certs = tls_stream.get_ref().1.peer_certificates();
            let credential_not_after = pooled_credential_not_after(
                peer_certs,
                gateway_not_after,
                &crl_index,
                dial_started_unix_secs,
            );
            let peer_spiffe_id = verified_peer_spiffe_id(peer_certs);

            let (stream_window_size, connection_window_size) = h2_window_sizes(pool_config);
            let mut builder = h2::client::Builder::new();
            // Bound the response header block a peer may push at us. An HBONE
            // peer holds a valid SVID, but a valid SVID is not a promise to
            // bound its own HEADERS/CONTINUATION block: a compromised in-mesh
            // workload or any waypoint the mesh routes through can answer a
            // CONNECT with a multi-megabyte block, and `h2` only installs a
            // receive-side cap when this setting is `Some` (its default is
            // 16 MiB). Every sibling backend transport already carries a bound —
            // `http2_pool.rs` and `grpc_proxy.rs` ride hyper's 16 KiB default and
            // `src/http3/client.rs` carries its own field-section ceiling — so
            // the mesh data path must not be the one unbounded reader. This dial
            // also backs the Sidecar mesh-mTLS CONNECT pool, which passes the
            // same 16 KiB default. Enforcement is stream-level: `h2` refuses the
            // oversized stream and the connection survives.
            builder
                .initial_window_size(stream_window_size)
                .initial_connection_window_size(connection_window_size)
                .max_frame_size(pool_config.http2_max_frame_size)
                .max_header_list_size(max_header_list_size)
                .max_concurrent_reset_streams(4096);
            // The DestinationRule `maxConcurrentStreams` / global stream cap,
            // exactly as `pool::hyper_h2_client_builder` applies it (issue
            // #7181): advertised to the peer as our own inbound cap, and our
            // own outbound CONNECT bound until the peer's SETTINGS replace it.
            // `max_concurrent_streams` alone caps only peer-initiated streams
            // on a client, so the keyed cap bounded nothing. After SETTINGS
            // the transport's `HboneConnectionLoad` keeps holding the cap
            // for carrier selection.
            if let Some(max_streams) = pool_config.http2_max_concurrent_streams {
                builder
                    .max_concurrent_streams(max_streams)
                    .initial_max_send_streams(max_streams as usize);
            }

            let (sender, mut connection) =
                builder
                    .handshake(tls_stream)
                    .await
                    .map_err(|e| HbonePoolError::H2Handshake {
                        host: target_host.to_string(),
                        message: e.to_string(),
                    })?;

            // Admit the established transport under the generation it was
            // dialed with. A withdrawal that landed mid-dial refuses it here,
            // BEFORE the driver is spawned and before the sender can be pooled
            // or served, so an old-generation connection can neither escape
            // retirement nor repopulate the pool.
            let gate = MeshTransportGate::with_verified_peer(peer_spiffe_id);
            if pool_config.enable_http2
                && let Some(ping_pong) = connection.ping_pong()
            {
                spawn_h2_keepalive(
                    ping_pong,
                    pool_config.http2_keep_alive_interval_seconds,
                    pool_config.http2_keep_alive_timeout_seconds,
                    gate.clone(),
                    keepalive_pool,
                );
            }

            let registration: Option<Arc<MeshTransportRegistration>> =
                match (trust_registry.as_ref(), admission_ticket) {
                    (Some(registry), Some(ticket)) => Some(
                        registry
                            .register(ticket, kind, gate.clone())
                            .map_err(|_| HbonePoolError::TrustWithdrawn)?,
                    ),
                    _ => None,
                };

            // TLS ALPN already proved H2 for this candidate. Drive it without
            // blocking healthy HBONE peers on a SETTINGS-derived sentinel.
            let driver_gate = gate.clone();
            tokio::spawn(async move {
                // The `maxConnections` slot lives exactly as long as the
                // connection driver, i.e. as long as the tunnel socket is open.
                let _conn_slot = conn_slot;
                // The registration lives exactly as long as the driver, so the
                // registry's live set IS the set of open mesh transports.
                let _registration = registration;
                tokio::pin!(connection);
                tokio::select! {
                    biased;
                    // Trust withdrawal. Returning here drops the HTTP/2
                    // connection, which closes the TLS socket and errors every
                    // CONNECT stream multiplexed on it — including tunnels that
                    // already left the pool and senders callers have cloned.
                    () = driver_gate.cancelled() => {
                        debug!(
                            "mesh h2 connect pool: HTTP/2 connection retired after gateway trust withdrawal"
                        );
                    }
                    // Keepalive PING failure (issue #4162). Distinct from trust
                    // withdrawal so a dead peer is never labeled as a withdrawn
                    // authority. Dropping the connection here makes the pooled
                    // SendRequest unusable for the next checkout.
                    () = driver_gate.keepalive_cancelled() => {
                        debug!(
                            "mesh h2 connect pool: HTTP/2 connection closed after keepalive failure"
                        );
                    }
                    result = &mut connection => {
                        if let Err(e) = result {
                            debug!("mesh h2 connect pool: HTTP/2 connection closed: {}", e);
                        }
                    }
                }
            });
            Ok(MeshH2Transport {
                sender,
                gate,
                load: HboneConnectionLoad::with_configured_stream_cap(
                    pool_config.http2_max_concurrent_streams,
                ),
                credential_not_after,
            })
        }
    })
    .await
    .map(|(transport, _)| transport)
    .map_err(|error| match error {
        crate::dns::CandidateConnectError::TimedOut { last_addr } => {
            HbonePoolError::ConnectTimeout {
                addr: last_addr.to_string(),
                timeout_ms: effective_connect_timeout_ms,
            }
        }
        crate::dns::CandidateConnectError::Failed { source, .. } => source,
    })
}

/// Open one HTTP/2 CONNECT stream to `target_host:target_port` over `sender`,
/// returning the bidirectional byte tunnel. `marker` stamps the optional
/// `x-ferrum-mesh-protocol` header (`Some("hbone")` for HBONE; `None` for a bare
/// Sidecar mesh-mTLS CONNECT), and `baggage` carries the optional W3C baggage
/// source identity (HBONE only — Sidecar mTLS authenticates the peer via its
/// client certificate and needs no baggage). A non-200 CONNECT response fails
/// closed.
pub(crate) async fn open_h2_connect_stream(
    transport: MeshH2Transport,
    target_host: &str,
    target_port: u16,
    baggage: Option<&str>,
    marker: Option<&'static str>,
) -> Result<H2ConnectTunnel, HbonePoolError> {
    open_h2_connect_stream_with_lease(transport, None, target_host, target_port, baggage, marker)
        .await
}

/// [`open_h2_connect_stream`] for a caller that already reserved this
/// stream's slot on the connection with [`HboneConnectionLoad::try_reserve`]
/// (the Sidecar mesh-mTLS raw-TCP tunnel lane, issue #7537). The reservation
/// becomes the tunnel's stream lease, so the slot stays counted from the
/// checkout until the tunnel drops and is released on any failed open.
pub(crate) async fn open_h2_connect_stream_reserved(
    transport: MeshH2Transport,
    reservation: HboneStreamLease,
    target_host: &str,
    target_port: u16,
    baggage: Option<&str>,
    marker: Option<&'static str>,
) -> Result<H2ConnectTunnel, HbonePoolError> {
    open_h2_connect_stream_with_lease(
        transport,
        Some(reservation),
        target_host,
        target_port,
        baggage,
        marker,
    )
    .await
}

async fn open_h2_connect_stream_with_lease(
    transport: MeshH2Transport,
    reservation: Option<HboneStreamLease>,
    target_host: &str,
    target_port: u16,
    baggage: Option<&str>,
    marker: Option<&'static str>,
) -> Result<H2ConnectTunnel, HbonePoolError> {
    let authority = authority_for_host_port(target_host, target_port);
    // Synchronous refusal: a transport retired between checkout and CONNECT may
    // not open a new stream, even though its socket has not finished closing.
    if transport.is_retired() {
        return Err(HbonePoolError::TrustWithdrawn);
    }
    if transport.keepalive_failed() {
        return Err(HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: MESH_KEEPALIVE_FAILED_MESSAGE.to_string(),
        });
    }
    let MeshH2Transport {
        sender, gate, load, ..
    } = transport;

    let mut request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(authority.as_str())
        .body(())
        .map_err(|e| HbonePoolError::InvalidConnectRequest {
            authority: authority.clone(),
            message: e.to_string(),
        })?;
    if let Some(baggage) = baggage {
        request.headers_mut().insert(
            BAGGAGE_HEADER,
            crate::util::http_headers::header_value_from_text(baggage).map_err(|e| {
                HbonePoolError::InvalidConnectRequest {
                    authority: authority.clone(),
                    message: e.to_string(),
                }
            })?,
        );
    }
    if let Some(marker) = marker {
        request.headers_mut().insert(
            "x-ferrum-mesh-protocol",
            http::HeaderValue::from_static(marker),
        );
    }

    let mut sender = sender
        .ready()
        .await
        .map_err(|e| HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: e.to_string(),
        })?;
    // `ready()` yields to the connection driver. A withdrawal can land after
    // the checkout-time check above but before readiness resolves; refuse at
    // the final pre-wire boundary so a retained sender cannot open a fresh
    // CONNECT stream during that interval.
    if gate.is_retired() {
        return Err(HbonePoolError::TrustWithdrawn);
    }
    if gate.keepalive_failed() {
        return Err(HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: MESH_KEEPALIVE_FAILED_MESSAGE.to_string(),
        });
    }
    // Counted from the send: a CONNECT parked pending-open behind the peer's
    // stream cap is load too. A failed open drops the lease on the way out. A
    // caller-reserved slot was already counted at checkout.
    let stream_lease = match reservation {
        Some(reserved) => reserved,
        None => load.lease(),
    };
    let (response_fut, send_stream) =
        sender
            .send_request(request, false)
            .map_err(|e| HbonePoolError::ConnectStream {
                authority: authority.clone(),
                message: e.to_string(),
            })?;
    let response = response_fut
        .await
        .map_err(|e| HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: e.to_string(),
        })?;
    // The response cannot precede the peer's SETTINGS, so the cap is known now.
    load.record_peer_max_streams(&sender);
    if response.status() != StatusCode::OK {
        return Err(HbonePoolError::ConnectRejected {
            authority,
            status: response.status().as_u16(),
        });
    }
    // Read the capability BEFORE `into_body()` consumes the response (issue
    // #5042 step 2). An absent or unrecognized value is "not advertised".
    let reuse_advertised =
        crate::modes::mesh::hbone::connect_response_advertises_tunnel_reuse(response.headers());
    Ok(H2ConnectTunnel {
        recv_stream: response.into_body(),
        send_stream,
        read_buf: Bytes::new(),
        write_closed: false,
        write_reservation: 0,
        gate,
        _stream_lease: stream_lease,
        reuse_advertised,
    })
}

/// Outcome of a successful WebSocket Extended CONNECT (RFC 8441) over an H2
/// session: the byte tunnel carrying the raw WebSocket frame stream, plus the
/// subprotocol the peer negotiated (forwarded to the originating client per RFC
/// 6455 §11.3.4 / RFC 8441 §5.2). The tunnel is the wire transport directly —
/// there is NO inner HTTP/1.1 upgrade handshake and NO `Sec-WebSocket-Key`
/// exchange (those are HTTP/1.1-only); the caller wraps the tunnel as a
/// `Role::Client` WebSocket framer.
pub struct H2WsConnectTunnel {
    pub tunnel: H2ConnectTunnel,
    /// Actual `2xx` HTTP status code returned by the peer for the Extended
    /// CONNECT upgrade (RFC 9113 §8.5 / RFC 8441 §4).
    pub status_code: u16,
    pub negotiated_subprotocol: Option<http::HeaderValue>,
    /// The peer's whole `Sec-WebSocket-Extensions` answer; a passthrough
    /// proxy that offered the extension forwards only its `permessage-deflate`
    /// part, and a `terminate` proxy validates all of it.
    pub backend_extensions: Option<http::HeaderValue>,
    /// The peer's end-to-end `2xx` response headers, collected with the
    /// backend-response strip (issue #7391).
    pub backend_response_headers: std::collections::HashMap<String, String>,
}

/// Open one HTTP/2 **Extended** CONNECT stream (RFC 8441 — `:method=CONNECT`
/// plus the `:protocol=websocket` pseudo-header) carrying the `:authority`
/// routing key over `sender`, returning the byte tunnel that carries the
/// WebSocket frame stream. This is the WebSocket analogue of
/// [`open_h2_connect_stream`]: the destination's mesh inbound listener (Sidecar
/// `:15006` / Ambient `:15008`, both advertise
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL`) treats the Extended CONNECT exactly as a
/// client-originated WebSocket upgrade and bridges it to the local app — so the
/// source must speak Extended CONNECT, NOT a bare CONNECT carrying an inner H1
/// handshake.
///
/// `authority` is the pre-built `:authority` the peer routes on — the caller
/// computes it with the same preserve-host / multi-port logic as the HTTP-family
/// mesh egress path so parity holds byte-for-byte (e.g. a port-less service
/// Host). It is independent of the connection's dial target (the connection is
/// already established on `sender`). `path_and_query` is the client's request
/// target (`:path`), preserved byte-for-byte so `ws://svc-b/ws?room=1` reaches
/// the destination as `/ws?room=1` (not `/`) — the caller derives it from the
/// computed backend URL and guarantees a leading `/`.
///
/// `ws_handshake_headers` are the forwardable WebSocket request headers (e.g.
/// `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions`, identity headers) that
/// ride the Extended CONNECT request; the RFC 6455 framing headers
/// (`Upgrade`/`Connection`/`Sec-WebSocket-Key`/`Sec-WebSocket-Version`) are NOT
/// sent — they are HTTP/1.1-only and the caller's frontend already stripped
/// them. `marker` stamps the optional `x-ferrum-mesh-protocol` header
/// (`Some("hbone")` for Ambient HBONE; `None` for a Sidecar mesh-mTLS dial), and
/// `baggage` carries the optional W3C baggage source identity (HBONE only).
///
/// Fails closed: if the peer never acknowledged
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL`, sending an Extended CONNECT would be a
/// protocol violation, so we return [`HbonePoolError::ExtendedConnectUnsupported`]
/// before sending anything. A non-200 response also fails closed; a `3xx`-`5xx`
/// one carries the peer's refusal ([`HbonePoolError::WebSocketUpgradeRefused`]).
///
/// `head_timeout` bounds the Extended CONNECT up to and including the peer's
/// response HEAD only. The optional body read of a refusal
/// ([`read_ws_upgrade_refusal_body`]) runs after that deadline with its own
/// short bound, so a refusal head that arrived in time is always relayed: a
/// slow refusal body can never turn it into a connect-timeout `502`
/// (GHSA-7x2j-3389-2h35).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_h2_ws_connect_stream_within(
    head_timeout: Duration,
    transport: MeshH2Transport,
    authority: &str,
    path_and_query: &str,
    ws_handshake_headers: &[(String, String)],
    baggage: Option<&str>,
    marker: Option<&'static str>,
    mesh_attempt: &MeshAttempt,
) -> Result<H2WsConnectTunnel, HbonePoolError> {
    let head = tokio::time::timeout(
        head_timeout,
        open_h2_ws_connect_stream_head(
            transport,
            authority,
            path_and_query,
            ws_handshake_headers,
            baggage,
            marker,
            mesh_attempt,
        ),
    )
    .await
    .map_err(|_| HbonePoolError::ConnectStream {
        authority: authority.to_string(),
        message: format!(
            "timed out after {}ms waiting for sidecar mesh-mTLS WebSocket Extended CONNECT \
             response",
            head_timeout.as_millis()
        ),
    })??;
    finish_ws_connect_head(head).await
}

/// The outcome of an Extended CONNECT once the peer's response head arrived:
/// an open tunnel, or a `3xx`-`5xx` refusal whose body is still to be read.
pub(crate) enum WsConnectHead {
    Open(Box<H2WsConnectTunnel>),
    Refused {
        authority: String,
        status: StatusCode,
        headers: http::HeaderMap,
        body: RecvStream,
    },
}

/// Turn a [`WsConnectHead`] into the opener result: an open tunnel, or the
/// carried [`HbonePoolError::WebSocketUpgradeRefused`] with the refusal body
/// when it ended within [`WS_UPGRADE_REFUSAL_BODY_WAIT`].
pub(crate) async fn finish_ws_connect_head(
    head: WsConnectHead,
) -> Result<H2WsConnectTunnel, HbonePoolError> {
    let (authority, status, headers, body) = match head {
        WsConnectHead::Open(tunnel) => return Ok(*tunnel),
        WsConnectHead::Refused {
            authority,
            status,
            headers,
            body,
        } => (authority, status, headers, body),
    };
    let complete_body = read_ws_upgrade_refusal_body(body).await;
    match super::WebSocketBackendRefusal::from_response_parts(status, &headers, complete_body) {
        Some(refusal) => Err(HbonePoolError::WebSocketUpgradeRefused {
            authority,
            status: status.as_u16(),
            refusal: Box::new(refusal),
        }),
        None => Err(HbonePoolError::ConnectRejected {
            authority,
            status: status.as_u16(),
        }),
    }
}

impl MeshH2Transport {
    /// Wrap a dedicated, non-pooled raw `h2` sender (e.g. a 1:1 h2c Unix
    /// WebSocket carrier whose driver and connection slot are owned by
    /// `UnixBackendConnectionPool`).
    #[cfg(unix)]
    pub(crate) fn dedicated(sender: SendRequest<Bytes>) -> Self {
        Self {
            sender,
            gate: MeshTransportGate::new(),
            load: HboneConnectionLoad::with_configured_stream_cap(None),
            credential_not_after: u64::MAX,
        }
    }
}

/// Open an RFC 8441 Extended CONNECT (`:protocol=websocket`, `:scheme=http`)
/// stream over a dedicated h2c Unix backend `h2` connection inside the
/// remaining establishment `deadline`.
///
/// Pre-send waits (`sender.ready()` and bounded `SETTINGS_ENABLE_CONNECT_PROTOCOL`
/// observation) map timeouts to pre-wire `UnixBackendError::H2HandshakeTimeout`.
/// A peer that never advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL` fails closed
/// with `HbonePoolError::ExtendedConnectUnsupported` (`502`, non-retryable).
/// Once `send_request` writes the Extended CONNECT request to the wire, a
/// deadline expiry maps to post-wire `UnixBackendError::WebSocketHandshakeTimeout`
/// (`504`, never connect-retried). A `3xx`–`5xx` refusal relays the backend's
/// status, headers, and bounded refusal body via `finish_ws_connect_head`.
#[cfg(unix)]
pub(crate) async fn open_unix_h2c_ws_connect_stream_within(
    sender: SendRequest<Bytes>,
    deadline: tokio::time::Instant,
    timeout_ms: u64,
    authority: &str,
    path_and_query: &str,
    ws_handshake_headers: &[(String, String)],
) -> Result<H2WsConnectTunnel, Box<dyn std::error::Error + Send + Sync>> {
    let transport = MeshH2Transport::dedicated(sender);
    let authority_owned = authority.to_string();
    let request = build_h2_ws_connect_request(
        "http",
        &authority_owned,
        path_and_query,
        ws_handshake_headers,
        None,
        None,
    )
    .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
    let outbound_offers = OutboundWsOffers::from_request_headers(request.headers());

    let MeshH2Transport {
        mut sender,
        gate,
        load,
        ..
    } = transport;

    // Pre-send readiness + RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL + positive
    // SETTINGS_MAX_CONCURRENT_STREAMS checks, all strictly inside the remaining
    // establishment deadline (pre-wire). Transport errors before `send_request`
    // queues any frame map to pre-wire `UnixBackendError::H2cRawHandshake`
    // (`ConnectionPoolError`) so retries and attempt accounting see them
    // accurately as pre-wire failures.
    match super::await_deadline_first(
        deadline,
        futures_util::future::poll_fn(|cx| sender.poll_ready(cx)),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return Err(Box::new(
                super::unix_backend::UnixBackendError::H2cRawHandshake(e),
            ));
        }
        Err(()) => {
            return Err(Box::new(
                super::unix_backend::UnixBackendError::H2HandshakeTimeout { timeout_ms },
            ));
        }
    }

    if !sender.is_extended_connect_protocol_enabled() {
        let poll_extended_connect = async {
            for attempt in 0..EXTENDED_CONNECT_SETTINGS_POLL_ATTEMPTS {
                if attempt == 0 {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(EXTENDED_CONNECT_SETTINGS_POLL_INTERVAL).await;
                }
                // Recheck sender readiness on every poll iteration: if the peer
                // closes or sends GOAWAY after initial SETTINGS, classify that
                // pre-wire transport loss as `H2cRawHandshake` rather than
                // misreporting `ExtendedConnectUnsupported`.
                futures_util::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
                if sender.is_extended_connect_protocol_enabled() {
                    return Ok::<bool, h2::Error>(true);
                }
            }
            futures_util::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
            Ok(sender.is_extended_connect_protocol_enabled())
        };
        let negotiated = match super::await_deadline_first(deadline, poll_extended_connect).await {
            Ok(Ok(negotiated)) => negotiated,
            Ok(Err(e)) => {
                return Err(Box::new(
                    super::unix_backend::UnixBackendError::H2cRawHandshake(e),
                ));
            }
            Err(()) => {
                return Err(Box::new(
                    super::unix_backend::UnixBackendError::H2HandshakeTimeout { timeout_ms },
                ));
            }
        };
        if !negotiated {
            return Err(Box::new(HbonePoolError::ExtendedConnectUnsupported {
                authority: authority_owned,
            }));
        }
    }

    // If the peer advertised `SETTINGS_MAX_CONCURRENT_STREAMS=0`, calling
    // `send_request` would only park a pending stream without transmitting any
    // HEADERS frame onto the wire. Wait for positive stream capacity inside the
    // same pre-wire establishment deadline so exhaustion stays a pre-wire
    // `H2HandshakeTimeout` (and peer closure stays `H2cRawHandshake`).
    if sender.current_max_send_streams() == 0 {
        let wait_stream_capacity = async {
            let mut attempt = 0usize;
            loop {
                if attempt == 0 {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(EXTENDED_CONNECT_SETTINGS_POLL_INTERVAL).await;
                }
                attempt += 1;
                futures_util::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
                if sender.current_max_send_streams() > 0 {
                    return Ok::<(), h2::Error>(());
                }
            }
        };
        match super::await_deadline_first(deadline, wait_stream_capacity).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(Box::new(
                    super::unix_backend::UnixBackendError::H2cRawHandshake(e),
                ));
            }
            Err(()) => {
                return Err(Box::new(
                    super::unix_backend::UnixBackendError::H2HandshakeTimeout { timeout_ms },
                ));
            }
        }
        if !sender.is_extended_connect_protocol_enabled() {
            return Err(Box::new(HbonePoolError::ExtendedConnectUnsupported {
                authority: authority_owned,
            }));
        }
    }

    // Re-check expiration immediately before queuing CONNECT so an already-
    // expired establishment deadline can never dispatch a request onto the wire.
    if tokio::time::Instant::now() >= deadline {
        return Err(Box::new(
            super::unix_backend::UnixBackendError::H2HandshakeTimeout { timeout_ms },
        ));
    }

    let stream_lease = load.lease();
    let (response_fut, send_stream) = sender.send_request(request, false).map_err(
        |e| -> Box<dyn std::error::Error + Send + Sync> {
            // Synchronous `send_request` failure happens before any frame is
            // queued. Distinguish transport/connection errors (pre-wire,
            // retryable) from local `UserError` request-construction errors
            // (non-retryable `InvalidConnectRequest`).
            if e.is_io() || e.reason().is_some() {
                Box::new(super::unix_backend::UnixBackendError::H2cRawHandshake(e))
            } else {
                Box::new(HbonePoolError::InvalidConnectRequest {
                    authority: authority_owned.clone(),
                    message: e.to_string(),
                })
            }
        },
    )?;
    // Drop the dedicated SendRequest handle immediately after queuing the one
    // Extended CONNECT stream so when the WebSocket stream closes, the 1:1 h2
    // driver sees zero remaining senders/streams and exits cleanly.
    drop(sender);

    // Post-wire response-head wait: the Extended CONNECT request has been
    // handed to the wire, so a deadline expiry here is post-wire
    // `WebSocketHandshakeTimeout` (never connect-retried).
    let response = match super::await_deadline_first(deadline, response_fut).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => {
            return Err(Box::new(HbonePoolError::ConnectStream {
                authority: authority_owned,
                message: e.to_string(),
            }));
        }
        Err(()) => {
            return Err(Box::new(
                super::unix_backend::UnixBackendError::WebSocketHandshakeTimeout { timeout_ms },
            ));
        }
    };

    let head = classify_ws_connect_response(
        authority_owned,
        response,
        send_stream,
        gate,
        stream_lease,
        &outbound_offers,
    )
    .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
    finish_ws_connect_head(head)
        .await
        .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
}

fn is_forbidden_h2_request_header(name: &str, value: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("host")
        || (name.eq_ignore_ascii_case("te") && !value.trim().eq_ignore_ascii_case("trailers"))
}

fn build_h2_ws_connect_request(
    scheme: &str,
    authority: &str,
    path_and_query: &str,
    ws_handshake_headers: &[(String, String)],
    baggage: Option<&str>,
    marker: Option<&'static str>,
) -> Result<Request<()>, HbonePoolError> {
    let uri = format!("{scheme}://{authority}{path_and_query}");
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(uri.as_str())
        .body(())
        .map_err(|e| HbonePoolError::InvalidConnectRequest {
            authority: authority.to_string(),
            message: e.to_string(),
        })?;
    // The `:protocol` pseudo-header is carried as an h2 extension; the h2 client
    // removes it from the request extensions and serializes it on the wire.
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("websocket"));
    if let Some(baggage) = baggage {
        request.headers_mut().insert(
            BAGGAGE_HEADER,
            crate::util::http_headers::header_value_from_text(baggage).map_err(|e| {
                HbonePoolError::InvalidConnectRequest {
                    authority: authority.to_string(),
                    message: e.to_string(),
                }
            })?,
        );
    }
    if let Some(marker) = marker {
        request.headers_mut().insert(
            "x-ferrum-mesh-protocol",
            http::HeaderValue::from_static(marker),
        );
    }
    for (name, value) in ws_handshake_headers {
        if is_forbidden_h2_request_header(name, value) {
            continue;
        }
        if let (Ok(header_name), Ok(header_value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            crate::util::http_headers::header_value_from_text(value),
        ) {
            request.headers_mut().append(header_name, header_value);
        }
    }
    // RFC 8441 §5 requires `sec-websocket-version: 13` on the Extended CONNECT
    // request. The H1/H2 bridge strips `sec-websocket-version` from
    // `client_headers` because tungstenite supplies it for HTTP/1.1 upgrades,
    // so ensure it is present here for standards-compliant HTTP/2 peers.
    if !request
        .headers()
        .contains_key(http::header::SEC_WEBSOCKET_VERSION)
    {
        request.headers_mut().insert(
            http::header::SEC_WEBSOCKET_VERSION,
            http::HeaderValue::from_static("13"),
        );
    }
    Ok(request)
}

/// Offers actually emitted on the outbound Extended CONNECT request, used to
/// validate the backend's `Sec-WebSocket-Protocol` and
/// `Sec-WebSocket-Extensions` negotiation per RFC 8441 §5 / RFC 6455 §4.1.
struct OutboundWsOffers {
    subprotocols: Vec<String>,
    extension_names_lower: Vec<String>,
    permessage_deflate_offers: Vec<String>,
}

impl OutboundWsOffers {
    fn from_request_headers(headers: &http::HeaderMap) -> Self {
        let mut subprotocols = Vec::new();
        for value in headers.get_all(http::header::SEC_WEBSOCKET_PROTOCOL) {
            if let Ok(raw) = value.to_str() {
                for token in raw.split(',') {
                    let trimmed = token.trim_matches(|c| c == ' ' || c == '\t');
                    if !trimmed.is_empty() {
                        subprotocols.push(trimmed.to_string());
                    }
                }
            }
        }
        let mut extension_names_lower = Vec::new();
        let mut permessage_deflate_offers = Vec::new();
        for value in headers.get_all(http::header::SEC_WEBSOCKET_EXTENSIONS) {
            if let Ok(raw) = value.to_str()
                && let Some(elements) = split_ws_extension_list(raw)
            {
                for element in elements {
                    let name = element
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim_matches(|c| c == ' ' || c == '\t');
                    if !name.is_empty() {
                        let lower = name.to_ascii_lowercase();
                        if lower == "permessage-deflate" {
                            permessage_deflate_offers.push(element.to_string());
                        }
                        extension_names_lower.push(lower);
                    }
                }
            }
        }
        Self {
            subprotocols,
            extension_names_lower,
            permessage_deflate_offers,
        }
    }
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn split_ws_extension_list(value: &str) -> Option<Vec<&str>> {
    let mut elements = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, byte) in value.bytes().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match byte {
            b'"' => in_quotes = true,
            b',' => {
                let element = value[start..index].trim_matches(|c| c == ' ' || c == '\t');
                if !element.is_empty() {
                    elements.push(element);
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }
    let element = value[start..].trim_matches(|c| c == ' ' || c == '\t');
    if !element.is_empty() {
        elements.push(element);
    }
    Some(elements)
}

fn validate_ws_connect_subprotocol(
    headers: &http::HeaderMap,
    offered: &[String],
) -> Result<Option<http::HeaderValue>, &'static str> {
    let mut values = headers.get_all(http::header::SEC_WEBSOCKET_PROTOCOL).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("backend returned multiple Sec-WebSocket-Protocol headers");
    }
    let raw = first
        .to_str()
        .map_err(|_| "backend returned non-ASCII Sec-WebSocket-Protocol")?;
    let selected = raw.trim_matches(|c| c == ' ' || c == '\t');
    if !is_http_token(selected) {
        return Err("backend returned invalid or multiple Sec-WebSocket-Protocol values");
    }
    if !offered.iter().any(|candidate| candidate == selected) {
        return Err("backend selected an unoffered Sec-WebSocket-Protocol");
    }
    if selected.len() == raw.len() {
        Ok(Some(first.clone()))
    } else {
        crate::util::http_headers::header_value_from_text(selected)
            .map(Some)
            .map_err(|_| "backend returned invalid Sec-WebSocket-Protocol")
    }
}

fn is_valid_quoted_string(value: &str) -> bool {
    let Some(inner) = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    let mut escaped = false;
    for byte in inner.bytes() {
        if escaped {
            // RFC 9110 §5.6.4 quoted-pair: HTAB / SP / VCHAR / obs-text
            if !(byte == b'\t' || (0x20..=0x7E).contains(&byte) || byte >= 0x80) {
                return false;
            }
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' || !(byte == b'\t' || (0x20..=0x7E).contains(&byte) || byte >= 0x80)
        {
            return false;
        }
    }
    !escaped
}

fn split_extension_params(element: &str) -> Option<(&str, Vec<&str>)> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, byte) in element.bytes().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match byte {
            b'"' => in_quotes = true,
            b';' => {
                parts.push(element[start..index].trim_matches(|c| c == ' ' || c == '\t'));
                start = index + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }
    parts.push(element[start..].trim_matches(|c| c == ' ' || c == '\t'));
    let (name, params) = parts.split_first()?;
    Some((name, params.to_vec()))
}

fn validate_ws_connect_extensions(
    headers: &http::HeaderMap,
    outbound_offers: &OutboundWsOffers,
) -> Result<Option<http::HeaderValue>, &'static str> {
    if headers
        .get_all(http::header::SEC_WEBSOCKET_EXTENSIONS)
        .iter()
        .next()
        .is_none()
    {
        return Ok(None);
    }
    let joined = super::backend_extensions_answer(headers)
        .ok_or("backend returned invalid Sec-WebSocket-Extensions")?;
    let raw = joined
        .to_str()
        .map_err(|_| "backend returned non-ASCII Sec-WebSocket-Extensions")?;
    let elements = split_ws_extension_list(raw)
        .ok_or("backend returned malformed Sec-WebSocket-Extensions")?;
    if elements.is_empty() {
        return Err("backend returned empty Sec-WebSocket-Extensions");
    }
    let mut seen_names_lower: Vec<String> = Vec::new();
    for element in elements {
        let (name, params) = split_extension_params(element)
            .ok_or("backend returned malformed Sec-WebSocket-Extensions parameters")?;
        if !is_http_token(name) {
            return Err("backend returned invalid Sec-WebSocket-Extensions token");
        }
        let lower = name.to_ascii_lowercase();
        if seen_names_lower.iter().any(|seen| seen == &lower) {
            return Err("backend returned duplicate Sec-WebSocket-Extensions entry");
        }
        if !outbound_offers
            .extension_names_lower
            .iter()
            .any(|offered| offered == &lower)
        {
            return Err("backend negotiated an unoffered Sec-WebSocket-Extensions value");
        }
        for param in params {
            if param.is_empty() {
                return Err("backend returned empty Sec-WebSocket-Extensions parameter");
            }
            match param.split_once('=') {
                Some((key, val)) => {
                    let key = key.trim_matches(|c| c == ' ' || c == '\t');
                    let val = val.trim_matches(|c| c == ' ' || c == '\t');
                    if !is_http_token(key) || !(is_http_token(val) || is_valid_quoted_string(val)) {
                        return Err(
                            "backend returned malformed Sec-WebSocket-Extensions parameter",
                        );
                    }
                }
                None => {
                    if !is_http_token(param) {
                        return Err(
                            "backend returned malformed Sec-WebSocket-Extensions parameter",
                        );
                    }
                }
            }
        }
        if lower == "permessage-deflate" {
            super::ws_permessage_deflate::validate_permessage_deflate_answer_against_offers(
                element,
                &outbound_offers.permessage_deflate_offers,
            )?;
        }
        seen_names_lower.push(lower);
    }
    Ok(Some(joined))
}

fn classify_ws_connect_response(
    authority: String,
    response: http::Response<RecvStream>,
    send_stream: SendStream<Bytes>,
    gate: MeshTransportGate,
    stream_lease: HboneStreamLease,
    outbound_offers: &OutboundWsOffers,
) -> Result<WsConnectHead, HbonePoolError> {
    let status = response.status();
    if !status.is_success() {
        // A `3xx`-`5xx` is the destination's application answer to the
        // upgrade (GHSA-7x2j-3389-2h35): hand back its head so the caller can
        // carry it to the relay after the head deadline, body read included.
        if (300..=599).contains(&status.as_u16()) {
            let (parts, body) = response.into_parts();
            return Ok(WsConnectHead::Refused {
                authority,
                status,
                headers: parts.headers,
                body,
            });
        }
        return Err(HbonePoolError::ConnectRejected {
            authority,
            status: status.as_u16(),
        });
    }
    let negotiated_subprotocol =
        validate_ws_connect_subprotocol(response.headers(), &outbound_offers.subprotocols)
            .map_err(|message| HbonePoolError::ConnectStream {
                authority: authority.clone(),
                message: message.to_string(),
            })?;
    let backend_extensions = validate_ws_connect_extensions(response.headers(), outbound_offers)
        .map_err(|message| HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: message.to_string(),
        })?;
    let mut backend_response_headers = std::collections::HashMap::new();
    super::collect_hyper_response_headers(response.headers(), &mut backend_response_headers);
    Ok(WsConnectHead::Open(Box::new(H2WsConnectTunnel {
        tunnel: H2ConnectTunnel {
            recv_stream: response.into_body(),
            send_stream,
            read_buf: Bytes::new(),
            write_closed: false,
            write_reservation: 0,
            gate,
            _stream_lease: stream_lease,
            // An RFC 8441 Extended CONNECT carries a WebSocket frame stream,
            // not an inner HTTP request/response exchange, so there is nothing
            // to reuse and the capability is deliberately not read here.
            reuse_advertised: false,
        },
        status_code: status.as_u16(),
        negotiated_subprotocol,
        backend_extensions,
        backend_response_headers,
    })))
}

/// Open the Extended CONNECT and wait for the peer's response head; see
/// [`open_h2_ws_connect_stream_within`].
async fn open_h2_ws_connect_stream_head(
    transport: MeshH2Transport,
    authority: &str,
    path_and_query: &str,
    ws_handshake_headers: &[(String, String)],
    baggage: Option<&str>,
    marker: Option<&'static str>,
    mesh_attempt: &MeshAttempt,
) -> Result<WsConnectHead, HbonePoolError> {
    // Synchronous refusal (issue #3859): a transport retired between checkout
    // and Extended CONNECT may not open a new stream.
    if transport.is_retired() {
        return Err(HbonePoolError::TrustWithdrawn);
    }
    if transport.keepalive_failed() {
        return Err(HbonePoolError::ConnectStream {
            authority: authority.to_string(),
            message: MESH_KEEPALIVE_FAILED_MESSAGE.to_string(),
        });
    }
    let MeshH2Transport {
        sender, gate, load, ..
    } = transport;
    // Owned copy for the error variants (which carry a `String`).
    let authority = authority.to_string();
    let request = build_h2_ws_connect_request(
        "https",
        &authority,
        path_and_query,
        ws_handshake_headers,
        baggage,
        marker,
    )?;
    let outbound_offers = OutboundWsOffers::from_request_headers(request.headers());

    let mut sender = sender
        .ready()
        .await
        .map_err(|e| HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: e.to_string(),
        })?;
    // Fail closed before sending: a peer that never acknowledged
    // `SETTINGS_ENABLE_CONNECT_PROTOCOL` would reset an Extended CONNECT stream.
    // The setting is learned from the peer's initial SETTINGS frame, which the
    // connection driver processes asynchronously — on a freshly handshaked
    // connection it may not be observed at the instant `ready()` first resolves.
    // Poll it with a short bounded wait (yielding so the driver can read the
    // frame) before declaring the peer incapable, so a healthy peer that simply
    // hasn't had its SETTINGS processed yet is not falsely rejected.
    if !sender.is_extended_connect_protocol_enabled() {
        let mut negotiated = false;
        for attempt in 0..EXTENDED_CONNECT_SETTINGS_POLL_ATTEMPTS {
            if attempt == 0 {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(EXTENDED_CONNECT_SETTINGS_POLL_INTERVAL).await;
            }
            if sender.is_extended_connect_protocol_enabled() {
                negotiated = true;
                break;
            }
        }
        if !negotiated {
            return Err(HbonePoolError::ExtendedConnectUnsupported { authority });
        }
    }
    // The bounded SETTINGS wait above yields. Re-check immediately before
    // `send_request` so a trust withdrawal cannot race that wait and enqueue a
    // new Extended CONNECT stream on the retired TLS session.
    if gate.is_retired() {
        return Err(HbonePoolError::TrustWithdrawn);
    }
    if gate.keepalive_failed() {
        return Err(HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: MESH_KEEPALIVE_FAILED_MESSAGE.to_string(),
        });
    }
    let stream_lease = load.lease();
    let (response_fut, send_stream) =
        sender
            .send_request(request, false)
            .map_err(|e| HbonePoolError::ConnectStream {
                authority: authority.clone(),
                message: e.to_string(),
            })?;
    mesh_attempt.handed_over(gate.verified_peer_spiffe_id());
    let response = response_fut
        .await
        .map_err(|e| HbonePoolError::ConnectStream {
            authority: authority.clone(),
            message: e.to_string(),
        })?;
    load.record_peer_max_streams(&sender);
    classify_ws_connect_response(
        authority,
        response,
        send_stream,
        gate,
        stream_lease,
        &outbound_offers,
    )
}

/// How long a Sidecar mesh-mTLS WebSocket refusal may wait for its body after
/// the refusal head arrived. A peer gateway writes the head and its small body
/// together, so this only absorbs frame-processing skew. It runs after the
/// head deadline ([`open_h2_ws_connect_stream_within`]), so a stalled or failed
/// body read only drops the body, never the refusal.
const WS_UPGRADE_REFUSAL_BODY_WAIT: Duration = Duration::from_millis(100);

/// The complete body of a refused Extended CONNECT, or `None` when it did not
/// end within [`WS_UPGRADE_REFUSAL_BODY_WAIT`], failed, or exceeded the relay
/// cap ([`super::WEBSOCKET_BACKEND_REFUSAL_MAX_BODY_BYTES`]). `None` makes the
/// relay carry an empty body without the representation headers.
async fn read_ws_upgrade_refusal_body(mut body: RecvStream) -> Option<Bytes> {
    if body.is_end_stream() {
        return Some(Bytes::new());
    }
    let collect = async {
        let mut collected = bytes::BytesMut::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.ok()?;
            let _ = body.flow_control().release_capacity(chunk.len());
            if collected.len() + chunk.len() > super::WEBSOCKET_BACKEND_REFUSAL_MAX_BODY_BYTES {
                return None;
            }
            collected.extend_from_slice(&chunk);
        }
        Some(collected.freeze())
    };
    tokio::time::timeout(WS_UPGRADE_REFUSAL_BODY_WAIT, collect)
        .await
        .ok()
        .flatten()
}

pub fn target_hbone_enabled(target: &UpstreamTarget) -> bool {
    target
        .tags
        .get(HBONE_TARGET_TAG)
        .is_some_and(|value| matches_boolish_true(value))
}

pub fn target_hbone_port(target: &UpstreamTarget) -> u16 {
    target
        .tags
        .get(HBONE_PORT_TAG)
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port > 0)
        .unwrap_or(ISTIO_HBONE_PORT)
}

/// The outer TCP/TLS host to dial for an HBONE target. Defaults to the target
/// host. A present-but-empty override fails closed so a malformed waypoint
/// target cannot silently downgrade to a direct workload dial.
pub fn target_hbone_dial_host(target: &UpstreamTarget) -> Result<&str, HbonePoolError> {
    match target.tags.get(HBONE_DIAL_HOST_TAG) {
        None => Ok(target.host.as_str()),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Err(HbonePoolError::InvalidDialHostTag {
                    value: value.clone(),
                    message: "dial host must not be empty".to_string(),
                })
            } else {
                Ok(trimmed)
            }
        }
    }
}

/// The inner HBONE CONNECT `:authority` HOST for this target — the real
/// destination pod address the dest relay dials under the open-relay guard.
/// Reads [`HBONE_AUTHORITY_HOST_TAG`] when present (AMBIENT CROSS-CLUSTER, whose
/// `target.host` is a scoped synthetic identity, NOT a dialable address), else
/// falls back to `target.host` (every in-cluster target, byte-identical to the
/// prior behavior). A present-but-empty override fails closed so a corrupt tag
/// can never produce a `:0`/empty CONNECT authority — the dispatch path treats
/// this as a fatal cross-cluster misconfiguration (502), never dialing the
/// synthetic identity as the authority.
pub fn target_hbone_authority_host(target: &UpstreamTarget) -> Result<&str, HbonePoolError> {
    match target.tags.get(HBONE_AUTHORITY_HOST_TAG) {
        None => Ok(target.host.as_str()),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Err(HbonePoolError::InvalidAuthorityHostTag {
                    value: value.clone(),
                    message: "HBONE CONNECT authority host must not be empty".to_string(),
                })
            } else {
                Ok(trimmed)
            }
        }
    }
}

/// The destination identity an outbound mesh dial must PIN, read from the
/// target's [`HBONE_PEER_SPIFFE_ID_TAG`] override, or else
/// [`MESH_SPIFFE_ID_TAG`]. `Ok(None)` when both are absent — operator-supplied
/// targets without a declared peer identity keep trust-domain-only
/// verification. A PRESENT but unparseable tag is an error so a corrupted
/// identity fails the dial closed instead of silently downgrading to unpinned
/// verification.
pub fn target_expected_peer_spiffe(
    target: &UpstreamTarget,
) -> Result<Option<crate::identity::SpiffeId>, HbonePoolError> {
    let value = target
        .tags
        .get(HBONE_PEER_SPIFFE_ID_TAG)
        .or_else(|| target.tags.get(MESH_SPIFFE_ID_TAG));
    match value {
        None => Ok(None),
        Some(value) => crate::identity::SpiffeId::new(value)
            .map(Some)
            .map_err(|e| HbonePoolError::InvalidPeerSpiffeTag {
                value: value.clone(),
                message: e.to_string(),
            }),
    }
}

/// The destination principal to report for a mesh target that declares none:
/// the peer verified on the connection that carried the traffic (issue #8094).
///
/// Cross-cluster targets drop `mesh.spiffe_id` because the remote east-west
/// gateway picks the workload behind its SNI passthrough, so only the finished
/// handshake knows which one answered. `None` for a target that names its
/// destination (`mesh.spiffe_id`, stamped from the target itself) or its relay
/// ([`HBONE_PEER_SPIFFE_ID_TAG`]): a relay's identity is not the destination's.
/// Observability only; nothing may authorize on it.
pub(crate) fn undeclared_destination_principal(
    target: &UpstreamTarget,
    verified_peer: Option<&Arc<str>>,
) -> Option<Arc<str>> {
    if target.tags.contains_key(MESH_SPIFFE_ID_TAG)
        || target.tags.contains_key(HBONE_PEER_SPIFFE_ID_TAG)
    {
        return None;
    }
    verified_peer.cloned()
}

/// Whether an HBONE target is a CROSS-CLUSTER east-west target (carries the
/// transport-agnostic [`crate::proxy::mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG`] =
/// boolish-true). Such a target dials the REMOTE east-west gateway
/// (`mesh.hbone_dial_host` / `mesh.hbone_port`) with the destination workload's
/// pod addr:app-port as the inner CONNECT `:authority` (= `target.host:port`)
/// and the destination service port's `p<port>.<fqdn>` alias as the outer-TLS SNI override
/// (`mesh.eastwest_sni`), using TRUST-DOMAIN-ONLY peer verification scoped to the
/// remote trust domain (`mesh.trust_domain`). The cross-cluster / SNI / trust
/// domain tags are shared with the Sidecar mesh-mTLS cross-cluster path (one
/// set of tag constants, defined in `mesh_mtls_pool`); the HBONE path layers the
/// HBONE transport tags (`mesh.hbone*`) on top.
pub fn target_hbone_cross_cluster(target: &UpstreamTarget) -> bool {
    target
        .tags
        .get(crate::proxy::mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG)
        .is_some_and(|value| matches_boolish_true(value))
}

/// The destination-service-FQDN outer-TLS SNI override a CROSS-CLUSTER HBONE
/// target MUST carry ([`crate::proxy::mesh_mtls_pool::MESH_EASTWEST_SNI_TAG`]).
/// `None` when absent OR empty so the dispatch path can FAIL CLOSED — a
/// cross-cluster HBONE dial without a usable SNI must be refused, never fall
/// back to the gateway address as SNI (which would break the passthrough route).
pub fn target_hbone_eastwest_sni(target: &UpstreamTarget) -> Option<&str> {
    target
        .tags
        .get(crate::proxy::mesh_mtls_pool::MESH_EASTWEST_SNI_TAG)
        .map(String::as_str)
        .filter(|sni| !sni.is_empty())
}

/// The remote trust domain a CROSS-CLUSTER HBONE target scopes verification to
/// ([`crate::proxy::mesh_mtls_pool::MESH_TRUST_DOMAIN_TAG`]). `None` when absent,
/// empty, or unparseable so the dispatch path can FAIL CLOSED — a cross-cluster
/// HBONE dial with no usable trust domain must be refused, never fall back to
/// any-federated verification (which would let a federated cert from a DIFFERENT
/// trust domain complete the handshake). Cross-cluster HBONE targets carry NO
/// `mesh.spiffe_id`, so this remote trust domain is the only identity constraint.
pub fn target_hbone_cross_cluster_trust_domain(
    target: &UpstreamTarget,
) -> Option<crate::identity::spiffe::TrustDomain> {
    target
        .tags
        .get(crate::proxy::mesh_mtls_pool::MESH_TRUST_DOMAIN_TAG)
        .filter(|value| !value.is_empty())
        .and_then(|value| crate::identity::spiffe::TrustDomain::new(value.as_str()).ok())
}

/// Resolved dial parameters for an Ambient HBONE CONNECT, derived ONCE from a
/// target's mesh tags — the HBONE counterpart of
/// [`crate::proxy::mesh_mtls_pool::MeshMtlsDialPlan`] (issue #3284).
///
/// The inline resolution in `proxy_to_backend_hbone` remains the HTTP path's
/// own (it maps each failure to its own 502 shape); this type exists so the
/// nested-HTTP/2 gRPC transport resolves the SAME tags with the SAME
/// fail-closed rules instead of re-deriving them, and every failure is an
/// ordinary [`HbonePoolError`] so callers keep one error mapping.
///
/// The two shapes:
/// - **In-cluster** (default): dial the workload/waypoint directly and PIN the
///   destination identity from `mesh.hbone_peer_spiffe_id` / `mesh.spiffe_id`.
///   A present-but-corrupt tag fails closed; an absent one keeps the
///   trust-domain-only verification operator-supplied targets have always had.
/// - **Cross-cluster** (`mesh.cross_cluster`): dial the REMOTE east-west
///   gateway (`mesh.hbone_dial_host`), override the ClientHello SNI to the
///   destination service FQDN (`mesh.eastwest_sni`), and scope verification to
///   the remote trust domain (`mesh.trust_domain`). Both are mandatory — a
///   missing one fails closed rather than dialing the gateway address as SNI or
///   falling back to any-federated verification.
#[derive(Debug)]
pub struct HboneDialPlan<'a> {
    /// Outer TCP/TLS host: the workload/waypoint in-cluster, the remote
    /// east-west gateway cross-cluster.
    pub dial_host: &'a str,
    /// Inner CONNECT `:authority` HOST — the REAL destination pod address the
    /// destination relay dials under the open-relay guard.
    pub app_host: &'a str,
    /// Peer HBONE listener port (`mesh.hbone_port`, default `:15008`).
    pub hbone_port: u16,
    /// Pinned destination workload identity (in-cluster), or `None`.
    pub expected_peer: Option<crate::identity::SpiffeId>,
    /// Remote trust domain verification is scoped to (cross-cluster only).
    pub expected_trust_domain: Option<crate::identity::spiffe::TrustDomain>,
    /// ClientHello SNI override (cross-cluster only). Borrowed from the target
    /// tag to avoid a per-dispatch allocation.
    pub sni_override: Option<&'a str>,
}

impl<'a> HboneDialPlan<'a> {
    /// Resolve the dial plan for `target`, or a fail-closed [`HbonePoolError`].
    /// Callers map the error to their own protocol-appropriate refusal — never
    /// a plaintext or non-HBONE fallback.
    pub fn resolve(target: &'a UpstreamTarget) -> Result<Self, HbonePoolError> {
        let dial_host = target_hbone_dial_host(target)?;
        if target_hbone_cross_cluster(target) && !target.tags.contains_key(HBONE_AUTHORITY_HOST_TAG)
        {
            return Err(HbonePoolError::MissingCrossClusterAuthorityHost);
        }
        let app_host = target_hbone_authority_host(target)?;
        let hbone_port = target_hbone_port(target);
        if target_hbone_cross_cluster(target) {
            // SNI override THEN trust domain, both mandatory — the same order
            // the HTTP dispatch path checks them inline.
            let sni_override =
                target_hbone_eastwest_sni(target).ok_or(HbonePoolError::MissingCrossClusterSni)?;
            let trust_domain = target_hbone_cross_cluster_trust_domain(target)
                .ok_or(HbonePoolError::MissingCrossClusterTrustDomain)?;
            Ok(Self {
                dial_host,
                app_host,
                hbone_port,
                expected_peer: None,
                expected_trust_domain: Some(trust_domain),
                sni_override: Some(sni_override),
            })
        } else {
            Ok(Self {
                dial_host,
                app_host,
                hbone_port,
                expected_peer: target_expected_peer_spiffe(target)?,
                expected_trust_domain: None,
                sni_override: None,
            })
        }
    }
}

pub(crate) fn authority_for_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The inner HTTP/1.1 WebSocket handshake `Host` for an Ambient HBONE WS egress
/// spoken THROUGH the byte tunnel.
///
/// When the route preserves the client Host (`preserve_host_header`) and the
/// client actually sent a non-empty Host, that Host rides through (mirroring the
/// HTTP HBONE relay, which forwards the client Host). Otherwise the fallback is
/// `authority_for_host_port(app_host, port)` — the REAL destination pod addr
/// (`mesh.hbone_authority_host`), NOT `target.host`.
///
/// This distinction is load-bearing for CROSS-CLUSTER targets: their
/// `target.host` is the scoped synthetic `mesh-xc-hbone|...` identity, which is
/// not a valid URI authority. Falling back to it would make
/// `ws://{target.host}...` an invalid WS URI that `into_client_request()`
/// rejects AFTER the tunnel is already established (issue #2010 codex). For
/// IN-CLUSTER targets `app_host == target.host` (the authority-host tag is
/// absent), so the fallback is byte-identical to the pre-fix behavior. Mirrors
/// `proxy_to_backend_hbone`, whose backend `Host` header is
/// `authority_for_host_port(app_host, port)` when the client Host is not
/// preserved.
pub fn hbone_ws_inner_host(
    client_host: Option<&str>,
    preserve_host_header: bool,
    app_host: &str,
    port: u16,
) -> String {
    match client_host {
        Some(host) if preserve_host_header && !host.is_empty() => host.to_string(),
        _ => authority_for_host_port(app_host, port),
    }
}

/// HTTP/2 flow control for a connection that multiplexes long-lived CONNECT
/// byte tunnels (issue #7537): both ends of a Sidecar or Ambient mesh
/// transport use it, the source for its pooled carriers and the destination
/// for its mesh inbound listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectMultiplexFlowControl {
    pub stream_window: u32,
    pub connection_window: u32,
    pub max_streams: u32,
}

/// The largest HTTP/2 flow-control window (RFC 9113 §6.9.1).
pub const H2_MAX_FLOW_CONTROL_WINDOW: u32 = (1 << 31) - 1;

/// Size receive windows and stream admission together so a stalled stream can
/// never starve its siblings on the same connection (issue #7537).
///
/// A tunnel whose consumer stops reading keeps up to one stream window of the
/// connection's receive credit. If the connection window covers every stream
/// it admits at a full stream window, then however many streams stall, each
/// live stream still has its own whole window. This returns the requested
/// stream window and stream cap with the connection window raised to
/// `max_streams × stream_window` (never lowered below the configured one).
/// When that exceeds the HTTP/2 maximum window, the stream window shrinks to
/// fit (not below the protocol's 65,535-byte initial window); if even that
/// cannot fit, the stream cap shrinks. An unlimited stream cap (`None`)
/// becomes the number of full stream windows the ceiling holds, since
/// admission without a bound cannot be covered.
pub fn connect_multiplex_flow_control(
    stream_window: u32,
    connection_window: u32,
    max_streams: Option<u32>,
) -> ConnectMultiplexFlowControl {
    use crate::config::types::MIN_HTTP2_WINDOW_SIZE;

    let ceiling = u64::from(H2_MAX_FLOW_CONTROL_WINDOW);
    let mut stream = u64::from(stream_window.max(MIN_HTTP2_WINDOW_SIZE));
    // An unlimited cap keeps the stream window and admits as many streams as
    // the ceiling covers at that window.
    let mut streams = match max_streams {
        Some(cap) => u64::from(cap.max(1)),
        None => (ceiling / stream).max(1),
    };
    if streams.saturating_mul(stream) > ceiling {
        stream = (ceiling / streams).max(u64::from(MIN_HTTP2_WINDOW_SIZE));
    }
    if streams.saturating_mul(stream) > ceiling {
        streams = (ceiling / stream).max(1);
    }
    let connection = u64::from(connection_window)
        .max(streams * stream)
        .min(ceiling);
    ConnectMultiplexFlowControl {
        stream_window: u32::try_from(stream).unwrap_or(H2_MAX_FLOW_CONTROL_WINDOW),
        connection_window: u32::try_from(connection).unwrap_or(H2_MAX_FLOW_CONTROL_WINDOW),
        max_streams: u32::try_from(streams).unwrap_or(u32::MAX),
    }
}

pub(crate) fn h2_window_sizes(pool_config: &PoolConfig) -> (u32, u32) {
    if pool_config.http2_adaptive_window {
        (
            pool_config
                .http2_initial_stream_window_size
                .max(ADAPTIVE_STREAM_WINDOW_SIZE),
            pool_config
                .http2_initial_connection_window_size
                .max(ADAPTIVE_CONNECTION_WINDOW_SIZE),
        )
    } else {
        (
            pool_config.http2_initial_stream_window_size,
            pool_config.http2_initial_connection_window_size,
        )
    }
}

pub fn svid_fingerprint(bundle: &SvidBundle) -> Result<String, HbonePoolError> {
    let leaf = bundle
        .cert_chain_der
        .first()
        .ok_or(HbonePoolError::NoLeafCert)?;
    let digest = Sha256::digest(leaf);
    let mut out = String::with_capacity(16);
    for byte in digest[..8].iter() {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn hbone_key_svid_fingerprint(key: &str) -> Option<&str> {
    key.split('|').nth(5)
}

/// Outcome of scanning one key's connections for a checkout (issue #5465).
pub(crate) struct LeastLoadedSelection {
    /// Index and open-stream count of the live, non-expired entry with the
    /// fewest open CONNECT streams among those still under their peer's stream
    /// cap; ties go to the lowest index.
    pub(crate) chosen: Option<(usize, usize)>,
    /// Same, ignoring the stream cap: where a caller queues when every live
    /// connection is saturated and the key is at its configured width.
    pub(crate) least_loaded: Option<(usize, usize)>,
    /// Live, non-expired entries seen (the key's current width).
    pub(crate) live: usize,
}

/// Measured-load selection: fewest open tunnels wins, an exact tie prefers the
/// earliest connection so light load concentrates on one connection while the
/// ones added under pressure idle out, and a connection at its peer's
/// `SETTINGS_MAX_CONCURRENT_STREAMS` is never chosen while a sibling has room.
/// A connection past its credential deadline (issue #7537) is never chosen.
pub(crate) fn select_least_loaded(entries: &[HbonePoolEntry], now: u64) -> LeastLoadedSelection {
    let mut chosen: Option<(usize, usize)> = None;
    let mut least_loaded: Option<(usize, usize)> = None;
    let mut live = 0;
    for (index, entry) in entries.iter().enumerate() {
        // A retired or keepalive-failed transport is never handed out again,
        // even before its socket has finished closing (issues #3859 / #4162).
        // One relaxed load each.
        if entry.transport.is_retired()
            || entry.transport.keepalive_failed()
            || entry.transport.credential_expired(now)
            || pooled_entry_idle_expired(entry, now)
        {
            continue;
        }
        live += 1;
        let active = entry.transport.load.active_streams();
        if least_loaded.is_none_or(|(_, best)| active < best) {
            least_loaded = Some((index, active));
        }
        if entry.transport.load.is_saturated() {
            continue;
        }
        if chosen.is_none_or(|(_, best)| active < best) {
            chosen = Some((index, active));
        }
    }
    LeastLoadedSelection {
        chosen,
        least_loaded,
        live,
    }
}

pub(crate) fn prune_pool_entries(entries: &mut Vec<HbonePoolEntry>) -> usize {
    let before = entries.len();
    let now = unix_secs();
    entries.retain(|entry| {
        // Retired by a gateway trust withdrawal: evict without consulting the
        // socket at all (issue #3859). Keepalive-failed transports are evicted
        // the same way so a black-holed peer cannot stay "healthy" (issue #4162),
        // and so are connections whose peer or gateway leaf has expired since
        // the handshake (issue #7537).
        if entry.transport.is_retired()
            || entry.transport.keepalive_failed()
            || entry.transport.credential_expired(now)
        {
            return false;
        }
        let sender = entry.transport.sender.clone();
        if matches!(sender.ready().now_or_never(), Some(Err(_))) {
            return false;
        }
        !pooled_entry_idle_expired(entry, now)
    });
    before.saturating_sub(entries.len())
}

fn record_hbone_evictions(count: usize) {
    record_pool_kind_evictions(crate::runtime_metrics::PoolKind::Hbone, count);
}

fn record_pool_kind_evictions(pool_kind: crate::runtime_metrics::PoolKind, count: usize) {
    crate::runtime_metrics::global_ref().record_pool_evictions(pool_kind, count as u64);
}

/// Seconds between idle sweeps: the global idle timeout clamped to `1..=60`,
/// or 60 when idle expiry is off globally (a per-proxy timeout may still
/// apply to individual entries).
fn idle_prune_interval_secs(pool_config: &PoolConfig) -> u64 {
    if pool_config.idle_timeout_seconds == 0 {
        60
    } else {
        pool_config.idle_timeout_seconds.clamp(1, 60)
    }
}

/// Periodic idle sweep for the HBONE / mesh CONNECT pool (issue #7182).
///
/// The rate-limited prune also runs on the cold create path, but a
/// destination that stops receiving lookups never reaches it, so without this
/// task its connections — sockets, DestinationRule `maxConnections` slots,
/// trust-registry registrations — would outlive `idleTimeout` indefinitely.
/// Holds only a `Weak` reference to the entry map, so the task ends with the
/// pool, exactly like the direct pools' sweepers. Spawned only inside a Tokio
/// runtime.
pub(crate) fn spawn_idle_entry_sweeper(
    entries: &Arc<DashMap<String, Vec<HbonePoolEntry>>>,
    pool_config: &PoolConfig,
    pool_kind: crate::runtime_metrics::PoolKind,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(entries);
    let interval = Duration::from_secs(idle_prune_interval_secs(pool_config));
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let Some(entries) = weak.upgrade() else { break };
            entries.retain(|_, entries| {
                record_pool_kind_evictions(pool_kind, prune_pool_entries(entries));
                !entries.is_empty()
            });
        }
    });
}

/// Remove the pool entry whose gate is `gate`. Identity match (not key-only)
/// so a concurrent checkout that replaced this transport under the same key
/// is not evicted (issue #4162). Mirrors `DashMap::remove_if` + `Arc::ptr_eq`
/// used by `GenericPool` pending-creation cleanup and the HTTP/3 / HTTP/2
/// pool invalidation pattern.
fn evict_hbone_entry_for_gate(
    entries: &DashMap<String, Vec<HbonePoolEntry>>,
    key: &str,
    gate: &MeshTransportGate,
    pool_kind: crate::runtime_metrics::PoolKind,
) {
    let mut removed = 0;
    {
        if let Some(mut shard) = entries.get_mut(key) {
            let before = shard.len();
            shard.retain(|entry| !entry.transport.gate.ptr_eq(gate));
            removed = before.saturating_sub(shard.len());
        }
    }
    entries.remove_if(key, |_, remaining| remaining.is_empty());
    record_pool_kind_evictions(pool_kind, removed);
}

// `last_used_secs`/`now_secs` are wall-clock `unix_secs()`. `GenericPool` no
// longer shares that convention: issue #4517 moved `PoolEntry.last_used_tick_ms`
// onto the process-monotonic tick, and this pool is the remaining wall-clock
// idle scheduler. A backward wall-clock step (NTP correction, VM resume) makes
// `saturating_sub` under-count idle time, so an idle entry may survive a few
// extra prune cycles until the clock catches up — never unbounded, since dead
// senders are still culled by the `ready()` health probe on both the read and
// write paths. A forward step larger than the timeout can evict one fresh
// entry, after which it self-heals. Migrating this pool's prune scheduler and
// this field together is the right place to remove that residual, not a
// piecemeal switch of this one field that would desync it from the rest of the
// pool's timing.
pub(crate) fn entry_idle_expired(
    last_used_secs: u64,
    idle_timeout_seconds: u64,
    now_secs: u64,
) -> bool {
    idle_timeout_seconds > 0 && now_secs.saturating_sub(last_used_secs) > idle_timeout_seconds
}

pub(crate) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub(crate) fn matches_boolish_true(value: &str) -> bool {
    value.eq_ignore_ascii_case("true")
        || value.eq_ignore_ascii_case("yes")
        || value.eq_ignore_ascii_case("on")
        || value == "1"
}

#[allow(clippy::too_many_arguments)]
fn with_hbone_pool_key<R>(
    host: &str,
    target_port: u16,
    hbone_port: u16,
    dns_override: Option<&str>,
    svid_fingerprint: &str,
    expected_peer: Option<&crate::identity::SpiffeId>,
    sni_override: Option<&str>,
    expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
    pool_config: &PoolConfig,
    f: impl FnOnce(&str) -> R,
) -> R {
    HBONE_POOL_KEY_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        write_hbone_pool_key(
            &mut buf,
            host,
            target_port,
            hbone_port,
            dns_override,
            svid_fingerprint,
            expected_peer,
            sni_override,
            expected_trust_domain,
            pool_config,
        );
        f(&buf)
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn pool_key_owned(
    host: &str,
    target_port: u16,
    hbone_port: u16,
    dns_override: Option<&str>,
    svid_fingerprint: &str,
    expected_peer: Option<&crate::identity::SpiffeId>,
    sni_override: Option<&str>,
    expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
    pool_config: &PoolConfig,
) -> String {
    with_hbone_pool_key(
        host,
        target_port,
        hbone_port,
        dns_override,
        svid_fingerprint,
        expected_peer,
        sni_override,
        expected_trust_domain,
        pool_config,
        |key| key.to_string(),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_hbone_pool_key(
    buf: &mut String,
    host: &str,
    target_port: u16,
    hbone_port: u16,
    dns_override: Option<&str>,
    svid_fingerprint: &str,
    expected_peer: Option<&crate::identity::SpiffeId>,
    sni_override: Option<&str>,
    expected_trust_domain: Option<&crate::identity::spiffe::TrustDomain>,
    pool_config: &PoolConfig,
) {
    buf.clear();
    // The pinned peer identity is connection identity, not policy: a pooled
    // mTLS connection verified against one expected SVID must never be reused
    // for a target that pins a different (or no) identity. The ClientHello SNI
    // override (the destination FQDN on cross-cluster east-west dials; empty
    // otherwise) follows the peer field so two cross-cluster targets to the
    // SAME gateway endpoint for DIFFERENT destination services keep isolated
    // connections (each needs its own outer-TLS SNI / passthrough route). The
    // expected trust domain (the remote TD a cross-cluster session was VERIFIED
    // against; empty otherwise) follows the SNI so a session verified against
    // remote trust domain B is never reused for C. `sni` and `td` are appended
    // AFTER `svid_fingerprint` so `hbone_key_svid_fingerprint`'s positional
    // parse (index 5) is unchanged — mirroring `write_mesh_mtls_pool_key`. With
    // `sni_override = None` and `expected_trust_domain = None` the two trailing
    // fields are empty, so the in-cluster HBONE / raw-TCP / UDP / WS keys are
    // byte-identical to the pre-cross-cluster format (`...|{peer}||`).
    let _ = write!(
        buf,
        "hbone|{host}|{target_port}|{hbone_port}|{}|{svid_fingerprint}|{}|{}|{}",
        dns_override.unwrap_or_default(),
        expected_peer.map(|peer| peer.as_str()).unwrap_or_default(),
        sni_override.unwrap_or_default(),
        expected_trust_domain
            .map(crate::identity::spiffe::TrustDomain::as_str)
            .unwrap_or_default()
    );
    write_pool_config_key(buf, pool_config);
}

pub(crate) fn write_pool_config_key(buf: &mut String, pool_config: &PoolConfig) {
    // Pool-MANAGEMENT policy is intentionally excluded from the key: it does
    // not change the h2-over-mTLS connection's identity or wire behavior, and
    // including it fragmented the pool (two proxies targeting the same sidecar
    // with the same SVID but different idle-timeout / per-host caps could not
    // share an established mTLS connection). Specifically:
    //   - idle_timeout_seconds is tracked per HbonePoolEntry for idle pruning;
    //   - http2_connections_per_host is applied as a max-entries cap at insert.
    // Only fields that affect the actual connection (protocol selection,
    // keepalive, and h2 SETTINGS) remain — mirroring the direct-H2 pool key,
    // per the "never add policy fields to pool keys" invariant.
    let _ = write!(
        buf,
        "|pool={},{},{},{},{},{},{},{},{}",
        u8::from(pool_config.enable_http_keep_alive),
        u8::from(pool_config.enable_http2),
        pool_config.tcp_keepalive_seconds,
        pool_config.http2_keep_alive_interval_seconds,
        pool_config.http2_keep_alive_timeout_seconds,
        pool_config.http2_initial_stream_window_size,
        pool_config.http2_initial_connection_window_size,
        u8::from(pool_config.http2_adaptive_window),
        pool_config.http2_max_frame_size
    );
    buf.push(',');
    match pool_config.http2_max_concurrent_streams {
        Some(value) => {
            let _ = write!(buf, "{value}");
        }
        None => buf.push_str("none"),
    }
}

fn spawn_h2_keepalive(
    mut ping_pong: h2::PingPong,
    interval_seconds: u64,
    timeout_seconds: u64,
    gate: MeshTransportGate,
    keepalive_pool: Option<HboneKeepalivePoolHandle>,
) {
    let interval_seconds = interval_seconds.max(1);
    let timeout_seconds = timeout_seconds.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        let mut keepalive_pool = keepalive_pool;
        loop {
            ticker.tick().await;
            let ping_failed = match tokio::time::timeout(
                Duration::from_secs(timeout_seconds),
                ping_pong.ping(h2::Ping::opaque()),
            )
            .await
            {
                Ok(Ok(_)) => false,
                Ok(Err(e)) => {
                    debug!("hbone_pool: HTTP/2 keepalive ping failed: {}", e);
                    true
                }
                Err(_) => {
                    debug!("hbone_pool: HTTP/2 keepalive ping timed out");
                    true
                }
            };
            if ping_failed {
                let _ = gate.abort_keepalive();
                if let Some(handle) = keepalive_pool.take() {
                    handle.evict(&gate);
                }
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::types::{
        AuthMode, BackendScheme, BackendTlsConfig, DispatchKind, ResolvedPortOverride,
        ResponseBodyMode,
    };
    use crate::dns::DnsConfig;
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::identity::{TrustBundle, TrustBundleSet};
    use crate::time_compat::UtcTimestamp;
    use arc_swap::ArcSwap;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn target_with_tags(tags: &[(&str, &str)]) -> UpstreamTarget {
        UpstreamTarget {
            host: "orders.default.svc.cluster.local".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags: tags
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<HashMap<_, _>>(),
            locality: None,
            path: None,
        }
    }

    fn test_proxy(connect_timeout_ms: u64) -> Proxy {
        let now = UtcTimestamp::now();
        Proxy {
            labels: Default::default(),
            id: "hbone-test".to_string(),
            namespace: crate::config::types::default_namespace(),
            name: None,
            hosts: vec![],
            listen_path: Some("/hbone".to_string()),
            backend_scheme: Some(BackendScheme::Http),
            dispatch_kind: DispatchKind::from(BackendScheme::Http),
            backend_host: "orders.default.svc.cluster.local".to_string(),
            backend_port: 8080,
            backend_path: None,
            strip_listen_path: true,
            preserve_host_header: false,
            backend_connect_timeout_ms: connect_timeout_ms,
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
    fn effective_connect_timeout_uses_policy_port_override() {
        let mut proxy = test_proxy(5_000);
        proxy.dispatch_port_overrides = Some(HashMap::from([(
            8080,
            ResolvedPortOverride {
                connect_timeout_ms: Some(30_000),
                ..ResolvedPortOverride::default()
            },
        )]));

        assert_eq!(
            effective_connect_timeout_ms_for_policy_port(&proxy, 8080),
            30_000
        );
        assert_eq!(
            effective_connect_timeout_ms_for_policy_port(&proxy, 9090),
            5_000
        );
    }

    #[test]
    fn hbone_tag_accepts_boolish_true_values() {
        for value in ["true", "TRUE", "1", "yes", "on"] {
            let target = target_with_tags(&[(HBONE_TARGET_TAG, value)]);
            assert!(target_hbone_enabled(&target), "{value} should enable HBONE");
        }
    }

    #[test]
    fn hbone_tag_rejects_absent_or_false_values() {
        assert!(!target_hbone_enabled(&target_with_tags(&[])));
        for value in ["false", "0", "off", "no", ""] {
            let target = target_with_tags(&[(HBONE_TARGET_TAG, value)]);
            assert!(
                !target_hbone_enabled(&target),
                "{value} should not enable HBONE"
            );
        }
    }

    #[test]
    fn hbone_port_defaults_and_overrides() {
        assert_eq!(target_hbone_port(&target_with_tags(&[])), ISTIO_HBONE_PORT);
        assert_eq!(
            target_hbone_port(&target_with_tags(&[(HBONE_PORT_TAG, "16008")])),
            16008
        );
        assert_eq!(
            target_hbone_port(&target_with_tags(&[(HBONE_PORT_TAG, "0")])),
            ISTIO_HBONE_PORT
        );
        assert_eq!(
            target_hbone_port(&target_with_tags(&[(HBONE_PORT_TAG, "not-a-port")])),
            ISTIO_HBONE_PORT
        );
    }

    #[test]
    fn hbone_dial_host_defaults_and_rejects_empty_override() {
        assert_eq!(
            target_hbone_dial_host(&target_with_tags(&[])).unwrap(),
            "orders.default.svc.cluster.local"
        );
        assert_eq!(
            target_hbone_dial_host(&target_with_tags(&[(HBONE_DIAL_HOST_TAG, "10.9.0.7")]))
                .unwrap(),
            "10.9.0.7"
        );
        assert!(matches!(
            target_hbone_dial_host(&target_with_tags(&[(HBONE_DIAL_HOST_TAG, " ")])),
            Err(HbonePoolError::InvalidDialHostTag { .. })
        ));
    }

    /// The inner-CONNECT `:authority` host falls back to `target.host` for an
    /// in-cluster target (no override tag) and reads the override for a
    /// cross-cluster target whose `target.host` is a scoped synthetic identity.
    /// A present-but-empty override fails CLOSED so dispatch never dials the
    /// synthetic identity as the CONNECT authority.
    #[test]
    fn hbone_authority_host_defaults_to_target_host_else_override() {
        // In-cluster: no tag ⇒ authority host = target.host (byte-identical to
        // the prior behavior).
        assert_eq!(
            target_hbone_authority_host(&target_with_tags(&[])).unwrap(),
            "orders.default.svc.cluster.local"
        );
        // Cross-cluster: the synthetic identity lives in `target.host`, the REAL
        // pod addr lives in the override tag, which is what the authority reads.
        let mut xc = target_with_tags(&[(HBONE_AUTHORITY_HOST_TAG, "10.244.5.5")]);
        xc.host = "mesh-xc-hbone|10.9.9.9|15443|10.244.5.5".to_string();
        assert_eq!(
            target_hbone_authority_host(&xc).unwrap(),
            "10.244.5.5",
            "the CONNECT authority must be the real pod addr, never the synthetic host"
        );
        // A present-but-empty override fails closed.
        assert!(matches!(
            target_hbone_authority_host(&target_with_tags(&[(HBONE_AUTHORITY_HOST_TAG, "  ")])),
            Err(HbonePoolError::InvalidAuthorityHostTag { .. })
        ));
    }

    #[test]
    fn hbone_peer_spiffe_override_takes_precedence_over_workload_spiffe() {
        let target = target_with_tags(&[
            (
                MESH_SPIFFE_ID_TAG,
                "spiffe://cluster.local/ns/default/sa/orders",
            ),
            (
                HBONE_PEER_SPIFFE_ID_TAG,
                "spiffe://cluster.local/ns/ferrum-system/sa/node-waypoint-a",
            ),
        ]);

        let expected = target_expected_peer_spiffe(&target)
            .expect("valid peer spiffe")
            .expect("peer spiffe present");
        assert_eq!(
            expected.as_str(),
            "spiffe://cluster.local/ns/ferrum-system/sa/node-waypoint-a"
        );
    }

    #[test]
    fn authority_for_host_port_brackets_ipv6_literals() {
        assert_eq!(
            authority_for_host_port("orders.default.svc.cluster.local", 8080),
            "orders.default.svc.cluster.local:8080"
        );
        assert_eq!(
            authority_for_host_port("2001:db8::10", 8080),
            "[2001:db8::10]:8080"
        );
        assert_eq!(
            authority_for_host_port("[2001:db8::10]", 8080),
            "[2001:db8::10]:8080"
        );
    }

    #[test]
    fn adaptive_window_lifts_hbone_initial_window_sizes() {
        let fixed = PoolConfig {
            http2_initial_stream_window_size: 65_535,
            http2_initial_connection_window_size: 131_072,
            http2_adaptive_window: false,
            ..PoolConfig::default()
        };
        assert_eq!(h2_window_sizes(&fixed), (65_535, 131_072));

        let adaptive = PoolConfig {
            http2_initial_stream_window_size: 65_535,
            http2_initial_connection_window_size: 131_072,
            http2_adaptive_window: true,
            ..PoolConfig::default()
        };
        assert_eq!(
            h2_window_sizes(&adaptive),
            (ADAPTIVE_STREAM_WINDOW_SIZE, ADAPTIVE_CONNECTION_WINDOW_SIZE)
        );
    }

    #[test]
    fn pool_key_includes_ports_dns_svid_and_effective_pool_config() {
        let pool_config = PoolConfig {
            idle_timeout_seconds: 12,
            enable_http_keep_alive: false,
            enable_http2: true,
            http2_connections_per_host: 3,
            tcp_keepalive_seconds: 22,
            http2_keep_alive_interval_seconds: 33,
            http2_keep_alive_timeout_seconds: 44,
            http2_initial_stream_window_size: 65_535,
            http2_initial_connection_window_size: 131_072,
            http2_adaptive_window: false,
            http2_max_frame_size: 16_384,
            http2_max_concurrent_streams: None,
            ..PoolConfig::default()
        };
        let pinned_peer =
            crate::identity::SpiffeId::new("spiffe://cluster.local/ns/default/sa/orders")
                .expect("valid spiffe id");
        let key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            Some("10.0.0.2"),
            "0123456789abcdef",
            Some(&pinned_peer),
            None,
            None,
            &pool_config,
        );
        // No cross-cluster SNI / trust-domain ⇒ two empty trailing fields after
        // the peer (byte-identical to the pre-cross-cluster format's tail except
        // for the two appended `||`).
        assert_eq!(
            key,
            "hbone|orders.default.svc.cluster.local|8080|15008|10.0.0.2|0123456789abcdef|spiffe://cluster.local/ns/default/sa/orders||"
                .to_string()
                + "|pool=0,1,22,33,44,65535,131072,0,16384,none"
        );
        // An unpinned dial must not share a connection with a pinned one.
        let unpinned_key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            Some("10.0.0.2"),
            "0123456789abcdef",
            None,
            None,
            None,
            &pool_config,
        );
        assert_ne!(
            key, unpinned_key,
            "pinned-peer identity is connection identity and must partition the pool"
        );
    }

    #[test]
    fn hbone_key_svid_fingerprint_reads_fingerprint_field() {
        // The fingerprint must stay at positional index 5 even with a
        // cross-cluster SNI + trust domain appended after it.
        let key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            Some("10.0.0.2"),
            "0123456789abcdef",
            None,
            Some("svc-b.default.svc.cluster.local"),
            Some(&TrustDomain::new("cluster-b.local").unwrap()),
            &PoolConfig::default(),
        );

        assert_eq!(hbone_key_svid_fingerprint(&key), Some("0123456789abcdef"));
        assert_eq!(hbone_key_svid_fingerprint("not-a-pool-key"), None);
    }

    #[test]
    fn pool_key_changes_when_per_proxy_pool_overrides_change() {
        let base_config = PoolConfig::default();
        let overridden_config = PoolConfig {
            // A genuine connection-affecting H2 setting (still part of the key
            // after pool-management policy was dropped from it).
            http2_initial_stream_window_size: base_config.http2_initial_stream_window_size + 1,
            ..base_config.clone()
        };

        let base_key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            None,
            "fingerprint",
            None,
            None,
            None,
            &base_config,
        );
        let overridden_key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            None,
            "fingerprint",
            None,
            None,
            None,
            &overridden_config,
        );

        assert_ne!(
            base_key, overridden_key,
            "HBONE pools with different effective per-proxy H2 sizing must not share senders"
        );
    }

    #[test]
    fn pool_key_ignores_pool_management_policy() {
        // F19: idle_timeout_seconds and http2_connections_per_host are
        // pool-management policy, not connection identity. Two proxies that
        // differ ONLY in those must produce the SAME key so they can share an
        // established mTLS connection to the same sidecar.
        let base_config = PoolConfig::default();
        let policy_only_config = PoolConfig {
            idle_timeout_seconds: base_config.idle_timeout_seconds + 100,
            http2_connections_per_host: base_config.http2_connections_per_host + 5,
            ..base_config.clone()
        };
        let base_key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            None,
            "fingerprint",
            None,
            None,
            None,
            &base_config,
        );
        let policy_only_key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            15008,
            None,
            "fingerprint",
            None,
            None,
            None,
            &policy_only_config,
        );
        assert_eq!(
            base_key, policy_only_key,
            "HBONE pool key must not be fragmented by idle-timeout / per-host-cap policy"
        );
    }

    #[test]
    fn idle_maintenance_removes_unreachable_empty_keys() {
        let pool_config = PoolConfig {
            idle_timeout_seconds: 1,
            ..PoolConfig::default()
        };
        let pool = HboneConnectionPool::new(
            pool_config,
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(None))),
            4,
        );

        pool.entries.insert(
            "hbone|old|8080|15008||oldfingerprint".to_string(),
            Vec::new(),
        );

        pool.maybe_prune_idle_entries();

        assert!(
            pool.entries.is_empty(),
            "map-level idle maintenance should drop keys with no live senders"
        );
    }

    #[test]
    fn idle_maintenance_prunes_orphaned_creation_locks() {
        let pool_config = PoolConfig {
            idle_timeout_seconds: 1,
            ..PoolConfig::default()
        };
        let pool = HboneConnectionPool::new(
            pool_config,
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(None))),
            4,
        );
        let stale_key = "hbone|stale|8080|15008||oldfingerprint".to_string();
        let active_key = "hbone|active|8080|15008||oldfingerprint".to_string();
        let active_lock = Arc::new(HboneCreationSlot::new());
        let active_ref = active_lock.clone();

        pool.creation_locks
            .insert(stale_key.clone(), Arc::new(HboneCreationSlot::new()));
        pool.creation_locks
            .insert(active_key.clone(), active_lock.clone());

        pool.maybe_prune_idle_entries();

        assert!(!pool.creation_locks.contains_key(&stale_key));
        assert!(
            pool.creation_locks.contains_key(&active_key),
            "in-flight creation locks with external references must survive pruning"
        );

        drop(active_ref);
        drop(active_lock);
        pool.last_idle_prune_unix_secs.store(0, Ordering::Relaxed);
        pool.maybe_prune_idle_entries();

        assert!(!pool.creation_locks.contains_key(&active_key));
    }

    fn svid_bundle(leaf: &[u8]) -> SvidBundle {
        let td = TrustDomain::new("cluster.local").unwrap();
        SvidBundle {
            spiffe_id: SpiffeId::from_parts(&td, "ns/default/sa/gateway").unwrap(),
            cert_chain_der: vec![leaf.to_vec()],
            private_key_pkcs8_der: Vec::new().into(),
            trust_bundles: TrustBundleSet::local_only(TrustBundle {
                trust_domain: td,
                x509_authorities: vec![],
                jwt_authorities: vec![],
                refresh_hint_seconds: None,
            }),
        }
    }

    fn key_for_fingerprint(host: &str, fingerprint: &str) -> String {
        pool_key_owned(
            host,
            8080,
            ISTIO_HBONE_PORT,
            None,
            fingerprint,
            None,
            None,
            None,
            &PoolConfig::default(),
        )
    }

    fn insert_empty_entry(pool: &HboneConnectionPool, key: &str) {
        pool.entries.insert(key.to_string(), Vec::new());
        pool.creation_locks
            .insert(key.to_string(), Arc::new(HboneCreationSlot::new()));
    }

    #[test]
    fn force_drain_svid_generation_removes_only_passed_generation() {
        let bundle_a = svid_bundle(b"generation-a-leaf");
        let fingerprint_a = svid_fingerprint(&bundle_a).unwrap();
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle_a))));
        let generation = Arc::new(AtomicU64::new(7));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );

        // Traffic under generation 7 builds the identity cache for A.
        let (_, cached_fp) = pool.current_svid_identity_cached().unwrap();
        assert_eq!(cached_fp.as_ref(), fingerprint_a);
        let key_a = key_for_fingerprint("a.default.svc.cluster.local", &fingerprint_a);
        insert_empty_entry(&pool, &key_a);

        // Rotation A -> B: slot swap, then the rotation consumer bumps the
        // generation. Traffic under generation 8 builds B entries.
        let bundle_b = svid_bundle(b"generation-b-leaf");
        let fingerprint_b = svid_fingerprint(&bundle_b).unwrap();
        gateway_svid.store(Arc::new(Some(bundle_b)));
        generation.store(8, Ordering::Release);
        let (_, cached_fp) = pool.current_svid_identity_cached().unwrap();
        assert_eq!(cached_fp.as_ref(), fingerprint_b);
        let key_b = key_for_fingerprint("b.default.svc.cluster.local", &fingerprint_b);
        insert_empty_entry(&pool, &key_b);

        // Rotation B -> C before A's drain timer fires.
        let bundle_c = svid_bundle(b"generation-c-leaf");
        let fingerprint_c = svid_fingerprint(&bundle_c).unwrap();
        gateway_svid.store(Arc::new(Some(bundle_c)));
        generation.store(9, Ordering::Release);
        let key_c = key_for_fingerprint("c.default.svc.cluster.local", &fingerprint_c);
        insert_empty_entry(&pool, &key_c);

        // A's delayed drain must remove only generation-7 (fingerprint A)
        // entries: B's own drain window has not elapsed yet.
        pool.force_drain_svid_generation(7);
        assert!(!pool.entries.contains_key(&key_a));
        assert!(pool.entries.contains_key(&key_b));
        assert!(pool.entries.contains_key(&key_c));
        assert!(!pool.creation_locks.contains_key(&key_a));
        assert!(pool.creation_locks.contains_key(&key_b));
        assert!(pool.creation_locks.contains_key(&key_c));

        // B's drain removes B; C (current) stays.
        pool.force_drain_svid_generation(8);
        assert!(!pool.entries.contains_key(&key_b));
        assert!(pool.entries.contains_key(&key_c));
        assert!(!pool.creation_locks.contains_key(&key_b));
        assert!(pool.creation_locks.contains_key(&key_c));
    }

    #[test]
    fn force_drain_svid_generation_records_rotation_with_no_traffic() {
        // No HBONE request runs between the slot swap and the drain timer:
        // the drain itself must refresh the identity cache, record the
        // outgoing fingerprint, and still drain the old generation.
        let bundle_a = svid_bundle(b"idle-generation-a");
        let fingerprint_a = svid_fingerprint(&bundle_a).unwrap();
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle_a))));
        let generation = Arc::new(AtomicU64::new(3));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );

        let (_, cached_fp) = pool.current_svid_identity_cached().unwrap();
        assert_eq!(cached_fp.as_ref(), fingerprint_a);
        let key_a = key_for_fingerprint("a.default.svc.cluster.local", &fingerprint_a);
        insert_empty_entry(&pool, &key_a);

        let bundle_b = svid_bundle(b"idle-generation-b");
        let fingerprint_b = svid_fingerprint(&bundle_b).unwrap();
        gateway_svid.store(Arc::new(Some(bundle_b)));
        generation.store(4, Ordering::Release);
        let key_b = key_for_fingerprint("b.default.svc.cluster.local", &fingerprint_b);
        insert_empty_entry(&pool, &key_b);

        pool.force_drain_svid_generation(3);
        assert!(!pool.entries.contains_key(&key_a));
        assert!(pool.entries.contains_key(&key_b));

        // Draining the current generation is a no-op: nothing was retired
        // under it.
        pool.force_drain_svid_generation(4);
        assert!(pool.entries.contains_key(&key_b));
    }

    #[test]
    fn force_drain_svid_generation_drains_all_without_svid() {
        let pool = HboneConnectionPool::new(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(None))),
            4,
        );
        let key = key_for_fingerprint("a.default.svc.cluster.local", "anyfingerprint");
        insert_empty_entry(&pool, &key);

        pool.force_drain_svid_generation(1);

        assert!(pool.entries.is_empty());
        assert!(pool.creation_locks.is_empty());
    }

    #[test]
    fn force_drain_sweeps_generations_at_or_below_passed() {
        // The slot-swap → generation-store race can file a fingerprint one
        // generation too low (see `force_drain_svid_generation` docs). A
        // record misfiled under an already-drained generation must be picked
        // up by the next drain rather than leaking until idle pruning.
        let bundle_a = svid_bundle(b"sweep-generation-a");
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle_a))));
        let generation = Arc::new(AtomicU64::new(7));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );
        pool.current_svid_identity_cached().unwrap();

        // Race: the slot swaps to B and traffic rebuilds the cache while the
        // rotation consumer has not stored generation 8 yet, so B is stamped
        // with generation 7.
        let bundle_b = svid_bundle(b"sweep-generation-b");
        let fingerprint_b = svid_fingerprint(&bundle_b).unwrap();
        gateway_svid.store(Arc::new(Some(bundle_b)));
        pool.current_svid_identity_cached().unwrap();
        // Generation 7's drain fires and consumes A's record.
        pool.force_drain_svid_generation(7);
        generation.store(8, Ordering::Release);
        let key_b = key_for_fingerprint("b.default.svc.cluster.local", &fingerprint_b);
        insert_empty_entry(&pool, &key_b);

        // Rotation B -> C files B's fingerprint under its (stale) stamped
        // generation 7 — a generation whose drain already ran.
        let bundle_c = svid_bundle(b"sweep-generation-c");
        let fingerprint_c = svid_fingerprint(&bundle_c).unwrap();
        gateway_svid.store(Arc::new(Some(bundle_c)));
        generation.store(9, Ordering::Release);
        pool.current_svid_identity_cached().unwrap();
        let key_c = key_for_fingerprint("c.default.svc.cluster.local", &fingerprint_c);
        insert_empty_entry(&pool, &key_c);

        // Generation 8's drain must sweep the misfiled record; C (newer)
        // stays untouched.
        pool.force_drain_svid_generation(8);
        assert!(
            !pool.entries.contains_key(&key_b),
            "record misfiled under an already-drained generation must be swept by the next drain"
        );
        assert!(pool.entries.contains_key(&key_c));
    }

    #[test]
    fn trust_bundle_only_rotation_retires_current_fingerprint() {
        // A trust-bundle-only reload keeps the leaf (and thus the
        // fingerprint) but still publishes a rotation: sessions verified
        // against the previous bundle must not outlive the drain window even
        // though their keys collide with current ones.
        let bundle_a = svid_bundle(b"bundle-rotation-leaf");
        let fingerprint = svid_fingerprint(&bundle_a).unwrap();
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle_a))));
        let generation = Arc::new(AtomicU64::new(5));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );
        pool.current_svid_identity_cached().unwrap();
        let key = key_for_fingerprint("a.default.svc.cluster.local", &fingerprint);
        insert_empty_entry(&pool, &key);

        // Same leaf, fresh slot store (the rotation watcher is change-gated,
        // so any store is a genuine material change — here: new trust
        // bundle). No traffic runs before the drain.
        gateway_svid.store(Arc::new(Some(svid_bundle(b"bundle-rotation-leaf"))));
        generation.store(6, Ordering::Release);

        pool.force_drain_svid_generation(5);
        assert!(
            !pool.entries.contains_key(&key),
            "old-trust-bundle sessions must drain even when the leaf fingerprint is unchanged"
        );
    }

    #[test]
    fn capped_registry_eviction_drains_evicted_generations() {
        let bundle_0 = svid_bundle(b"evict-leaf-0");
        let fingerprint_0 = svid_fingerprint(&bundle_0).unwrap();
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle_0))));
        let generation = Arc::new(AtomicU64::new(0));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );
        pool.current_svid_identity_cached().unwrap();
        let key_0 = key_for_fingerprint("a.default.svc.cluster.local", &fingerprint_0);
        insert_empty_entry(&pool, &key_0);

        // Rotation storm overflows the registry; generation 0's record is
        // evicted before any drain timer fires — its entries must drain at
        // eviction instead of leaking until idle pruning.
        for revision in 1..=(MAX_RETIRED_SVID_GENERATIONS as u64 + 2) {
            let leaf = format!("evict-leaf-{revision}");
            gateway_svid.store(Arc::new(Some(svid_bundle(leaf.as_bytes()))));
            generation.store(revision, Ordering::Release);
            pool.current_svid_identity_cached().unwrap();
        }

        assert!(
            !pool.entries.contains_key(&key_0),
            "registry cap eviction must drain the evicted generation's entries"
        );
        assert!(pool.retired_svid_fingerprints.len() <= MAX_RETIRED_SVID_GENERATIONS);
    }

    #[test]
    fn per_generation_retired_list_is_capped_and_drains_overflow() {
        let bundle_0 = svid_bundle(b"frozen-leaf-0");
        let fingerprint_0 = svid_fingerprint(&bundle_0).unwrap();
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle_0))));
        // Frozen generation counter: a starved rotation consumer stamps every
        // rotation with the same generation, funnelling all retirements into
        // one bucket.
        let generation = Arc::new(AtomicU64::new(3));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );
        pool.current_svid_identity_cached().unwrap();
        let key_0 = key_for_fingerprint("a.default.svc.cluster.local", &fingerprint_0);
        insert_empty_entry(&pool, &key_0);

        for revision in 1..=(MAX_RETIRED_FINGERPRINTS_PER_GENERATION as u64 * 2) {
            let leaf = format!("frozen-leaf-{revision}");
            gateway_svid.store(Arc::new(Some(svid_bundle(leaf.as_bytes()))));
            pool.current_svid_identity_cached().unwrap();
        }

        let bucket_len = pool
            .retired_svid_fingerprints
            .get(&3)
            .map(|bucket| bucket.len())
            .unwrap_or(0);
        assert!(
            bucket_len <= MAX_RETIRED_FINGERPRINTS_PER_GENERATION,
            "per-generation bucket must stay bounded under a frozen generation counter"
        );
        assert!(
            !pool.entries.contains_key(&key_0),
            "fingerprints evicted from a full bucket must drain their entries"
        );
    }

    #[test]
    fn retired_fingerprint_registry_is_capped() {
        let bundle = svid_bundle(b"cap-initial-leaf");
        let gateway_svid = Arc::new(ArcSwap::new(Arc::new(Some(bundle))));
        let generation = Arc::new(AtomicU64::new(0));
        let pool = HboneConnectionPool::new_with_svid_generation(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            gateway_svid.clone(),
            4,
            generation.clone(),
        );
        pool.current_svid_identity_cached().unwrap();

        // Rotation storm with the drain window disabled: nothing consumes the
        // retired records, so the registry must stay capped.
        for revision in 1..=(MAX_RETIRED_SVID_GENERATIONS as u64 * 3) {
            let leaf = format!("cap-leaf-{revision}");
            gateway_svid.store(Arc::new(Some(svid_bundle(leaf.as_bytes()))));
            generation.store(revision, Ordering::Release);
            pool.current_svid_identity_cached().unwrap();
        }

        assert!(pool.retired_svid_fingerprints.len() <= MAX_RETIRED_SVID_GENERATIONS);
    }

    #[tokio::test]
    async fn coalesced_creation_lock_wait_obeys_connect_timeout() {
        let pool_config = PoolConfig {
            idle_timeout_seconds: 60,
            ..PoolConfig::default()
        };
        let pool = HboneConnectionPool::new(
            pool_config.clone(),
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(None))),
            4,
        );
        let proxy = test_proxy(10);
        let key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            ISTIO_HBONE_PORT,
            None,
            "fingerprint",
            None,
            None,
            None,
            &pool_config,
        );
        let creation_lock = Arc::new(HboneCreationSlot::new());
        let _held_guard = match creation_lock.join().wait().await {
            SharedCreationRole::Creator(lease) => lease,
            SharedCreationRole::Failed(_) => panic!("a fresh slot must elect a creator"),
        };
        pool.creation_locks
            .insert(key.clone(), creation_lock.clone());

        let started = Instant::now();
        let err = pool
            .get_or_create_sender(
                &proxy,
                "orders.default.svc.cluster.local",
                "orders.default.svc.cluster.local",
                8080,
                8080,
                ISTIO_HBONE_PORT,
                None,
                None,
                None,
                &key,
                &pool_config,
                None,
                PoolCreateCaller::Request,
            )
            .await
            .expect_err("coalesced lock wait should time out");

        assert!(
            started.elapsed() < Duration::from_secs(1),
            "lock wait must respect backend_connect_timeout_ms instead of queueing indefinitely"
        );
        match err {
            HbonePoolError::ConnectStream { authority, message } => {
                assert_eq!(authority, "orders.default.svc.cluster.local:8080");
                assert!(message.contains("waiting to coalesce HBONE HTTP/2 sender creation"));
            }
            other => panic!("expected ConnectStream timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coalesced_creation_lock_wait_obeys_connect_timeout_override() {
        let pool_config = PoolConfig {
            idle_timeout_seconds: 60,
            ..PoolConfig::default()
        };
        let pool = HboneConnectionPool::new(
            pool_config.clone(),
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(None))),
            4,
        );
        let proxy = test_proxy(2_000);
        let key = pool_key_owned(
            "orders.default.svc.cluster.local",
            8080,
            ISTIO_HBONE_PORT,
            None,
            "fingerprint",
            None,
            None,
            None,
            &pool_config,
        );
        let creation_lock = Arc::new(HboneCreationSlot::new());
        let _held_guard = match creation_lock.join().wait().await {
            SharedCreationRole::Creator(lease) => lease,
            SharedCreationRole::Failed(_) => panic!("a fresh slot must elect a creator"),
        };
        pool.creation_locks
            .insert(key.clone(), creation_lock.clone());

        let started = Instant::now();
        let err = pool
            .get_or_create_sender(
                &proxy,
                "orders.default.svc.cluster.local",
                "orders.default.svc.cluster.local",
                8080,
                8080,
                ISTIO_HBONE_PORT,
                None,
                None,
                None,
                &key,
                &pool_config,
                Some(Duration::from_millis(25)),
                PoolCreateCaller::Request,
            )
            .await
            .expect_err("coalesced lock wait should time out");

        assert!(
            started.elapsed() < Duration::from_secs(1),
            "lock wait must respect the connect timeout override instead of the proxy default"
        );
        match err {
            HbonePoolError::ConnectStream { authority, message } => {
                assert_eq!(authority, "orders.default.svc.cluster.local:8080");
                assert!(message.contains("timed out after 25ms"));
            }
            other => panic!("expected ConnectStream timeout, got {other:?}"),
        }
    }

    /// Issue #6032: a capability probe dials under a capped connect budget, so
    /// its failure is never delivered to the request waiters that joined it.
    /// They re-elect and dial under their own budget, and still coalesce among
    /// themselves: one probe dial plus exactly one request dial.
    #[tokio::test]
    async fn probe_owned_dial_failure_is_not_broadcast_to_request_waiters() {
        // Accept-and-close peer: every dial fails its TLS handshake, and the
        // accept count is the number of physical dials.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind HBONE peer");
        let hbone_port = listener.local_addr().expect("peer addr").port();
        let dials = Arc::new(AtomicUsize::new(0));
        let peer = tokio::spawn({
            let dials = Arc::clone(&dials);
            async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    dials.fetch_add(1, Ordering::SeqCst);
                    drop(tcp);
                }
            }
        });

        let pool_config = PoolConfig {
            idle_timeout_seconds: 60,
            ..PoolConfig::default()
        };
        let pool = Arc::new(HboneConnectionPool::new(
            pool_config.clone(),
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(Some(svid_bundle(b"probe-leaf"))))),
            4,
        ));
        let proxy = test_proxy(5_000);
        let key = pool_key_owned(
            "127.0.0.1",
            8080,
            hbone_port,
            None,
            "fingerprint",
            None,
            None,
            None,
            &pool_config,
        );
        // Hold the key's creation lock so the probe, then both requests, queue
        // on it before anyone dials. The lock is FIFO, so the probe creates.
        let creation_lock = Arc::new(HboneCreationSlot::new());
        let held = match creation_lock.join().wait().await {
            SharedCreationRole::Creator(lease) => lease,
            SharedCreationRole::Failed(_) => panic!("a fresh slot must elect a creator"),
        };
        pool.creation_locks
            .insert(key.clone(), creation_lock.clone());

        let spawn_dial = |budget: Option<Duration>, caller: PoolCreateCaller| {
            let pool = Arc::clone(&pool);
            let proxy = proxy.clone();
            let key = key.clone();
            let pool_config = pool_config.clone();
            tokio::spawn(async move {
                pool.get_or_create_sender(
                    &proxy,
                    "127.0.0.1",
                    "127.0.0.1",
                    8080,
                    8080,
                    hbone_port,
                    None,
                    None,
                    None,
                    &key,
                    &pool_config,
                    budget,
                    caller,
                )
                .await
                .map(|_| ())
            })
        };
        let settle = || async {
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
        };
        let probe = spawn_dial(
            Some(Duration::from_secs(5)),
            PoolCreateCaller::CapabilityProbe,
        );
        settle().await;
        let first_request = spawn_dial(None, PoolCreateCaller::Request);
        settle().await;
        let second_request = spawn_dial(None, PoolCreateCaller::Request);
        settle().await;
        assert_eq!(dials.load(Ordering::SeqCst), 0, "nobody dials while queued");
        drop(held);

        let probe = probe.await.expect("probe task");
        assert!(
            matches!(probe, Err(HbonePoolError::TlsHandshake { .. })),
            "the probe fails its own dial: {probe:?}"
        );
        for request in [first_request, second_request] {
            let outcome = request.await.expect("request task");
            assert!(
                matches!(outcome, Err(HbonePoolError::TlsHandshake { .. })),
                "each request sees a failure of a dial made under its own budget: {outcome:?}"
            );
        }
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "the probe's failure must not reach the request waiters, which re-elect onto one \
             dial of their own"
        );
        peer.abort();
    }

    #[test]
    fn idle_expiration_uses_last_used_time() {
        let now: u64 = 1_000_000;

        assert!(
            entry_idle_expired(now - 2, 1, now),
            "entries idle longer than the timeout should expire"
        );
        assert!(
            !entry_idle_expired(now, 1, now),
            "freshly used entries should stay in the pool"
        );
        assert!(
            !entry_idle_expired(now - 60, 0, now),
            "zero idle timeout disables idle pruning"
        );
    }

    #[test]
    fn fingerprint_uses_first_eight_sha256_bytes_of_leaf_cert() {
        let td = TrustDomain::new("cluster.local").unwrap();
        let bundle = SvidBundle {
            spiffe_id: SpiffeId::from_parts(&td, "ns/default/sa/gateway").unwrap(),
            cert_chain_der: vec![b"leaf-cert".to_vec(), b"intermediate".to_vec()],
            private_key_pkcs8_der: Vec::new().into(),
            trust_bundles: TrustBundleSet::local_only(TrustBundle {
                trust_domain: td,
                x509_authorities: vec![],
                jwt_authorities: vec![],
                refresh_hint_seconds: None,
            }),
        };

        let expected_digest = Sha256::digest(b"leaf-cert");
        let mut expected = String::new();
        for byte in expected_digest[..8].iter() {
            let _ = write!(expected, "{byte:02x}");
        }

        assert_eq!(svid_fingerprint(&bundle).unwrap(), expected);
    }

    #[test]
    fn capability_failure_requires_protocol_or_configuration_evidence() {
        let dns_failure = HbonePoolError::DnsLookup {
            host: "orders.default.svc.cluster.local".to_string(),
            message: "temporary resolver failure".to_string(),
            egress_policy_denied: false,
        };
        assert!(
            !dns_failure.is_capability_failure(),
            "a DNS outage must fail the request without permanently disabling HBONE"
        );

        let timeout = HbonePoolError::ConnectTimeout {
            addr: "10.0.0.8:15008".to_string(),
            timeout_ms: 1_000,
        };
        assert!(
            !timeout.is_capability_failure(),
            "a peer startup timeout must remain retryable after the peer recovers"
        );

        let refused = HbonePoolError::Connect {
            addr: "10.0.0.8:15008".to_string(),
            source: std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "peer is restarting",
            ),
        };
        assert!(
            !refused.is_capability_failure(),
            "connection refusal during a rolling restart must not poison the capability cache"
        );

        let rejected = HbonePoolError::ConnectRejected {
            authority: "orders.default.svc.cluster.local:8080".to_string(),
            status: 403,
        };
        assert!(
            !rejected.is_capability_failure(),
            "policy or workload-level CONNECT rejection must not downgrade HBONE support"
        );

        let stream_failure = HbonePoolError::ConnectStream {
            authority: "orders.default.svc.cluster.local:8080".to_string(),
            message: "stream reset".to_string(),
        };
        assert!(
            !stream_failure.is_capability_failure(),
            "a single CONNECT stream failure should not mark the sidecar HBONE-unsupported"
        );

        let h2_failure = HbonePoolError::H2Handshake {
            host: "orders.default.svc.cluster.local".to_string(),
            message: "peer reset connection during HTTP/2 preface".to_string(),
        };
        assert!(
            !h2_failure.is_capability_failure(),
            "post-TLS H2 handshake loss during peer restart must preserve prior capability"
        );

        let tls_reset_error = std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "peer reset during handshake",
        );
        let tls_reset = HbonePoolError::TlsHandshake {
            host: "orders.default.svc.cluster.local".to_string(),
            source: tls_reset_error,
        };
        assert!(
            !tls_reset.is_capability_failure(),
            "TLS transport interruption during peer restart must preserve prior capability"
        );

        let tls_protocol_error = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "peer certificate or protocol rejected",
        );
        let alpn_rejection = HbonePoolError::TlsHandshake {
            host: "orders.default.svc.cluster.local".to_string(),
            source: tls_protocol_error,
        };
        assert!(
            alpn_rejection.is_capability_failure(),
            "explicit HBONE TLS/ALPN rejection remains capability evidence"
        );
    }

    #[test]
    fn with_hbone_pool_key_matches_pool_key_owned() {
        let pool_config = PoolConfig::default();
        let owned = pool_key_owned(
            "host",
            8080,
            15008,
            None,
            "fp",
            None,
            None,
            None,
            &pool_config,
        );
        let via_callback = with_hbone_pool_key(
            "host",
            8080,
            15008,
            None,
            "fp",
            None,
            None,
            None,
            &pool_config,
            |key| key.to_string(),
        );
        assert_eq!(owned, via_callback);
    }

    /// CROSS-CLUSTER pool-key isolation: a `sni_override` and/or an
    /// `expected_trust_domain` MUST partition the pool — a session verified
    /// against trust domain B and routed by SNI for service-X is never reused for
    /// a different SNI / trust domain on the SAME `(host, port)` gateway endpoint.
    /// `None`/`None` (in-cluster) stays byte-identical to the prior format.
    #[test]
    fn cross_cluster_sni_and_trust_domain_partition_the_pool_key() {
        let pool_config = PoolConfig::default();
        let td_b = TrustDomain::new("cluster-b.local").unwrap();
        let td_c = TrustDomain::new("cluster-c.local").unwrap();

        // In-cluster baseline (no SNI / TD override).
        let in_cluster = pool_key_owned(
            "10.9.9.9",
            8080,
            15443,
            None,
            "fp",
            None,
            None,
            None,
            &pool_config,
        );
        // Cross-cluster to service-X in TD-B over the SAME gateway endpoint.
        let xc_b_svc_x = pool_key_owned(
            "10.9.9.9",
            8080,
            15443,
            None,
            "fp",
            None,
            Some("svc-x.default.svc.cluster.local"),
            Some(&td_b),
            &pool_config,
        );
        // Same gateway endpoint + same TD-B but a DIFFERENT destination service
        // (different SNI) — distinct passthrough route, must not share.
        let xc_b_svc_y = pool_key_owned(
            "10.9.9.9",
            8080,
            15443,
            None,
            "fp",
            None,
            Some("svc-y.default.svc.cluster.local"),
            Some(&td_b),
            &pool_config,
        );
        // Same gateway endpoint + same SNI but a DIFFERENT trust domain — a
        // session verified against TD-C must never be reused as TD-B.
        let xc_c_svc_x = pool_key_owned(
            "10.9.9.9",
            8080,
            15443,
            None,
            "fp",
            None,
            Some("svc-x.default.svc.cluster.local"),
            Some(&td_c),
            &pool_config,
        );

        assert_ne!(
            in_cluster, xc_b_svc_x,
            "a cross-cluster SNI/TD session must not share with an in-cluster one"
        );
        assert_ne!(
            xc_b_svc_x, xc_b_svc_y,
            "different destination SNIs on the same gateway endpoint must partition the pool"
        );
        assert_ne!(
            xc_b_svc_x, xc_c_svc_x,
            "different trust domains on the same gateway endpoint must partition the pool"
        );
    }

    #[test]
    fn read_path_returns_none_on_empty_and_missing_keys() {
        let pool = HboneConnectionPool::new(
            PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            Arc::new(ArcSwap::new(Arc::new(None))),
            4,
        );
        assert!(pool.try_cached_sender_read("missing").is_none());
        pool.entries.insert("empty".to_string(), Vec::new());
        assert!(pool.try_cached_sender_read("empty").is_none());
    }

    #[test]
    fn connect_phase_reset_classifies_as_refused() {
        let reset = HbonePoolError::Connect {
            addr: "127.0.0.1:15008".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"),
        };
        assert_eq!(reset.error_class(), ErrorClass::ConnectionRefused);

        let timed_out = HbonePoolError::Connect {
            addr: "127.0.0.1:15008".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"),
        };
        assert_eq!(timed_out.error_class(), ErrorClass::ConnectionTimeout);
    }

    // Establish a raw (plaintext) h2 client connection to an in-process h2
    // server listening on loopback, returning the client `SendRequest`. No TLS:
    // these tests exercise the Extended CONNECT request shape + fail-closed
    // gate, which are independent of the SVID-mTLS transport the production dial
    // wraps it in.
    async fn h2_client_to(addr: std::net::SocketAddr) -> MeshH2Transport {
        let tcp = TcpStream::connect(addr).await.expect("client tcp connect");
        let (sender, connection) = h2::client::handshake(tcp)
            .await
            .expect("client h2 handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        MeshH2Transport::ungoverned(sender.ready().await.expect("client sender ready"))
    }

    #[tokio::test]
    async fn ws_extended_connect_fails_closed_when_peer_lacks_connect_protocol() {
        // Server does NOT call `enable_connect_protocol`, so an Extended CONNECT
        // would be a protocol violation. The opener must fail closed BEFORE
        // sending a request rather than dialing the peer regardless.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind h2 server");
        let addr = listener.local_addr().expect("server addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("server accept");
            // Default builder: SETTINGS_ENABLE_CONNECT_PROTOCOL is NOT advertised.
            let mut conn = h2::server::handshake(tcp).await.expect("server handshake");
            // Drive the connection so SETTINGS are exchanged; the client should
            // reject before sending any request, so no stream is expected.
            let _ = conn.accept().await;
        });

        let sender = h2_client_to(addr).await;
        let result = open_h2_ws_connect_stream_within(
            Duration::from_secs(10),
            sender,
            "orders.default.svc.cluster.local:8080",
            "/",
            &[],
            None,
            None,
            &MeshAttempt::default(),
        )
        .await;
        match result {
            Err(HbonePoolError::ExtendedConnectUnsupported { authority }) => {
                assert_eq!(authority, "orders.default.svc.cluster.local:8080");
            }
            Err(other) => panic!("expected ExtendedConnectUnsupported, got error {other:?}"),
            Ok(_) => panic!("expected ExtendedConnectUnsupported, got an open tunnel"),
        }
        server.abort();
    }

    #[tokio::test]
    async fn ws_extended_connect_refusal_is_carried_for_the_relay() {
        // GHSA-7x2j-3389-2h35: the destination gateway relays its backend's
        // 401 on the Extended CONNECT response. The opener must carry that
        // answer (status, stripped headers, complete body) for the WebSocket
        // relay, not collapse it into a breaker-tripping ConnectRejected.
        let body = r#"{"error":"backend-auth"}"#;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind h2 server");
        let addr = listener.local_addr().expect("server addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("server accept");
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut conn = builder
                .handshake::<_, Bytes>(tcp)
                .await
                .expect("server handshake");
            let (_request, mut respond) = conn
                .accept()
                .await
                .expect("server has a stream")
                .expect("accepted request");
            let response = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("www-authenticate", "Bearer realm=\"ws\"")
                .header("content-type", "application/json")
                .header("x-gateway-error", "forged")
                .body(())
                .expect("build response");
            let mut send = respond
                .send_response(response, false)
                .expect("send response");
            send.send_data(Bytes::from_static(body.as_bytes()), true)
                .expect("send body");
            // Keep driving the connection so the frames are flushed.
            while conn.accept().await.is_some() {}
        });

        let sender = h2_client_to(addr).await;
        // `H2WsConnectTunnel` deliberately has no `Debug`, so match rather
        // than `expect_err`.
        let Err(error) = open_h2_ws_connect_stream_within(
            Duration::from_secs(10),
            sender,
            "orders.default.svc.cluster.local:8080",
            "/ws",
            &[],
            None,
            None,
            &MeshAttempt::default(),
        )
        .await
        else {
            panic!("a 401 is not an open tunnel");
        };
        assert_eq!(error.public_status(), Some(401));
        assert_eq!(error.error_class(), ErrorClass::ProtocolError);
        let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(error);
        let refusal = crate::proxy::websocket_backend_refusal(boxed.as_ref())
            .expect("the shared relay must find the mesh refusal");
        assert_eq!(refusal.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            refusal.headers.get("www-authenticate").map(String::as_str),
            Some("Bearer realm=\"ws\"")
        );
        assert!(!refusal.headers.contains_key("x-gateway-error"));
        assert_eq!(refusal.body.as_ref(), body.as_bytes());
        server.abort();
    }

    #[tokio::test]
    async fn ws_extended_connect_refusal_head_survives_a_slow_body_past_the_deadline() {
        // Round-2 review (sol F1): the head deadline must not erase a refusal
        // whose head arrived in time. The peer sends the 401 head at once and
        // its body only after both the head deadline and the body wait, so
        // the refusal is relayed with an empty body and no representation
        // headers instead of a connect-timeout ConnectStream (a 502).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind h2 server");
        let addr = listener.local_addr().expect("server addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("server accept");
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut conn = builder
                .handshake::<_, Bytes>(tcp)
                .await
                .expect("server handshake");
            let (_request, mut respond) = conn
                .accept()
                .await
                .expect("server has a stream")
                .expect("accepted request");
            let response = http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("www-authenticate", "Bearer realm=\"ws\"")
                .header("content-type", "application/json")
                .body(())
                .expect("build response");
            let mut send = respond
                .send_response(response, false)
                .expect("send response");
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(800)).await;
                let _ = send.send_data(Bytes::from_static(b"{}"), true);
            });
            while conn.accept().await.is_some() {}
        });

        let sender = h2_client_to(addr).await;
        // `H2WsConnectTunnel` deliberately has no `Debug`, so match rather
        // than `expect_err`.
        let Err(error) = open_h2_ws_connect_stream_within(
            Duration::from_millis(250),
            sender,
            "orders.default.svc.cluster.local:8080",
            "/ws",
            &[],
            None,
            None,
            &MeshAttempt::default(),
        )
        .await
        else {
            panic!("a 401 is not an open tunnel");
        };
        match error {
            HbonePoolError::WebSocketUpgradeRefused {
                status, refusal, ..
            } => {
                assert_eq!(status, 401);
                assert_eq!(
                    refusal.headers.get("www-authenticate").map(String::as_str),
                    Some("Bearer realm=\"ws\"")
                );
                assert!(refusal.body.is_empty());
                assert!(!refusal.headers.contains_key("content-type"));
            }
            other => panic!("the in-time refusal head must be kept, got {other:?}"),
        }
        server.abort();
    }

    #[tokio::test]
    async fn ws_extended_connect_opens_tunnel_and_relays_bytes() {
        // Server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL, accepts the
        // Extended CONNECT (200) echoing a negotiated subprotocol, then echoes
        // payload bytes back over the stream body — proving the opener produces
        // a working bidirectional tunnel and surfaces the subprotocol.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind h2 server");
        let addr = listener.local_addr().expect("server addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("server accept");
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut conn = builder
                .handshake::<_, Bytes>(tcp)
                .await
                .expect("server handshake");
            let (request, mut respond) = conn
                .accept()
                .await
                .expect("server has a stream")
                .expect("accepted request");
            // The request must be an Extended CONNECT carrying :protocol=websocket.
            assert_eq!(request.method(), &Method::CONNECT);
            assert_eq!(
                request
                    .extensions()
                    .get::<h2::ext::Protocol>()
                    .map(|p| p.as_str().to_string()),
                Some("websocket".to_string())
            );
            // The client's non-root `:path` must be preserved byte-for-byte
            // (codex finding #2): a hard-coded `/` would drop `?room=1` and the
            // destination would route + build the local WS backend URL wrong.
            assert_eq!(
                request
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string()),
                Some("/ws?room=1".to_string()),
                "the WebSocket :path+query must survive the Extended CONNECT"
            );
            assert_eq!(
                request
                    .headers()
                    .get("sec-websocket-protocol")
                    .and_then(|v| v.to_str().ok()),
                Some("chat")
            );
            // Echo the stream body in its OWN task and keep polling the
            // connection below: `SendStream::send_data` only QUEUES frames; the
            // h2 connection future is what flushes them to the socket. If the
            // echo ran inline here, the task would park on the next
            // `body.data().await` (Pending) after echoing the first frame and
            // never drive the connection, so the echoed bytes would sit unflushed
            // and the client's read would hang. This mirrors the working
            // server pattern in `tests/integration/gateway_hbone_pool_tests.rs`.
            tokio::spawn(async move {
                let mut body = request.into_body();
                let response = http::Response::builder()
                    .status(StatusCode::OK)
                    .header("sec-websocket-protocol", "chat")
                    .body(())
                    .expect("build response");
                let mut send = respond
                    .send_response(response, false)
                    .expect("send response");
                // Echo each inbound data chunk back over the response body.
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.expect("server recv chunk");
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    if send.send_data(chunk, false).is_err() {
                        return;
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
            });
            // Drive the connection so queued response frames flush and the client
            // can read the echo; this returns once the connection closes.
            while let Some(next) = conn.accept().await {
                if next.is_err() {
                    break;
                }
            }
        });

        let sender = h2_client_to(addr).await;
        let ws = open_h2_ws_connect_stream_within(
            Duration::from_secs(10),
            sender,
            "orders.default.svc.cluster.local:8080",
            "/ws?room=1",
            &[("Sec-WebSocket-Protocol".to_string(), "chat".to_string())],
            None,
            None,
            &MeshAttempt::default(),
        )
        .await
        .expect("extended connect tunnel opens");

        assert_eq!(
            ws.negotiated_subprotocol
                .as_ref()
                .and_then(|v| v.to_str().ok()),
            Some("chat"),
            "the negotiated subprotocol must be surfaced to the caller"
        );

        // Round-trip bytes over the raw tunnel (the WebSocket frame transport).
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tunnel = ws.tunnel;
        tunnel
            .write_all(b"frame-bytes")
            .await
            .expect("tunnel write");
        tunnel.flush().await.expect("tunnel flush");
        let mut buf = [0u8; 11];
        tunnel.read_exact(&mut buf).await.expect("tunnel read echo");
        assert_eq!(&buf, b"frame-bytes");
        server.abort();
    }

    #[tokio::test]
    async fn ws_extended_connect_validates_negotiated_headers_and_accepts_2xx() {
        // Shared Sidecar path (`open_h2_ws_connect_stream_within`):
        // 1. Rejects an unoffered Sec-WebSocket-Protocol with post-wire ConnectStream.
        // 2. Rejects an unoffered Sec-WebSocket-Extensions with post-wire ConnectStream.
        // 3. Accepts a non-200 2xx (201 Created) CONNECT response per RFC 9113 §8.5.
        async fn run_case(
            resp_status: StatusCode,
            resp_headers: Vec<(&'static str, &'static str)>,
            req_headers: Vec<(String, String)>,
        ) -> Result<H2WsConnectTunnel, HbonePoolError> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind h2 server");
            let addr = listener.local_addr().expect("server addr");
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("server accept");
                let mut builder = h2::server::Builder::new();
                builder.enable_connect_protocol();
                let mut conn = builder
                    .handshake::<_, Bytes>(tcp)
                    .await
                    .expect("server handshake");
                if let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let mut resp = http::Response::builder().status(resp_status);
                    for (k, v) in resp_headers {
                        resp = resp.header(k, v);
                    }
                    let _send = respond
                        .send_response(resp.body(()).expect("response"), false)
                        .expect("send response");
                    while conn.accept().await.is_some() {}
                }
            });
            let sender = h2_client_to(addr).await;
            let res = open_h2_ws_connect_stream_within(
                Duration::from_secs(10),
                sender,
                "orders.default.svc.cluster.local:8080",
                "/ws",
                &req_headers,
                None,
                None,
                &MeshAttempt::default(),
            )
            .await;
            server.abort();
            res
        }

        // Unoffered subprotocol -> ConnectStream (ProtocolError)
        let err = run_case(
            StatusCode::OK,
            vec![("sec-websocket-protocol", "unoffered")],
            vec![("Sec-WebSocket-Protocol".to_string(), "chat".to_string())],
        )
        .await
        .err()
        .expect("unoffered subprotocol must fail");
        assert!(matches!(err, HbonePoolError::ConnectStream { .. }));

        // Unsolicited extension -> ConnectStream (ProtocolError)
        let err = run_case(
            StatusCode::OK,
            vec![("sec-websocket-extensions", "permessage-deflate")],
            vec![],
        )
        .await
        .err()
        .expect("unsolicited extension must fail");
        assert!(matches!(err, HbonePoolError::ConnectStream { .. }));

        // Passthrough negative cases when permessage-deflate WAS offered:
        // out-of-range window bits, malformed `=invalid` param, duplicate extension,
        // and unoffered `client_max_window_bits` must all fail closed.
        for bad_ext in [
            "permessage-deflate; server_max_window_bits=99",
            "permessage-deflate; =invalid",
            "permessage-deflate, permessage-deflate",
            "permessage-deflate; client_max_window_bits=12",
        ] {
            let err = run_case(
                StatusCode::OK,
                vec![("sec-websocket-extensions", bad_ext)],
                vec![(
                    "Sec-WebSocket-Extensions".to_string(),
                    "permessage-deflate".to_string(),
                )],
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("bad extension answer {bad_ext:?} must fail"));
            assert!(
                matches!(err, HbonePoolError::ConnectStream { .. }),
                "bad extension answer {bad_ext:?} must return ConnectStream, got {err:?}"
            );
        }

        // Valid 201 Created CONNECT with matching subprotocol & valid deflate -> Ok with status_code=201
        let tunnel = run_case(
            StatusCode::CREATED,
            vec![
                ("sec-websocket-protocol", "chat"),
                (
                    "sec-websocket-extensions",
                    "permessage-deflate; server_no_context_takeover",
                ),
            ],
            vec![
                ("Sec-WebSocket-Protocol".to_string(), "chat".to_string()),
                (
                    "Sec-WebSocket-Extensions".to_string(),
                    "permessage-deflate".to_string(),
                ),
            ],
        )
        .await
        .expect("201 Created CONNECT must succeed");
        assert_eq!(tunnel.status_code, 201);
        assert_eq!(
            tunnel
                .negotiated_subprotocol
                .as_ref()
                .and_then(|v| v.to_str().ok()),
            Some("chat")
        );

        // RFC 7692 §7.2.1: client_max_window_bits in the client offer is a hint,
        // so a larger valid 8..=15 server answer (10 -> 12) must succeed.
        let tunnel = run_case(
            StatusCode::OK,
            vec![(
                "sec-websocket-extensions",
                "permessage-deflate; client_max_window_bits=12",
            )],
            vec![(
                "Sec-WebSocket-Extensions".to_string(),
                "permessage-deflate; client_max_window_bits=10".to_string(),
            )],
        )
        .await
        .expect("RFC 7692 §7.2.1 larger client_max_window_bits answer must succeed");
        assert_eq!(
            tunnel
                .backend_extensions
                .as_ref()
                .and_then(|v| v.to_str().ok()),
            Some("permessage-deflate; client_max_window_bits=12")
        );
    }
}
