//! Backend capability registry keyed by deduplicated backend target identity.
//!
//! The request hot path consults this registry to decide whether plain HTTPS
//! traffic should use the native HTTP/3 pool, the direct HTTP/2 pool, or the
//! generic reqwest path. Capabilities are learned at startup and refreshed by
//! a background task so protocol discovery stays out of the hot proxy path.

use dashmap::DashMap;
use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::Notify;

use crate::config::types::{BackendScheme, Proxy, UpstreamTarget};
use crate::tls::backend::{append_optional_pool_key_component, append_pool_key_component};

thread_local! {
    /// Reused per-thread buffer for capability-key lookups on the request hot
    /// path. Mirrors the zero-allocation strategy used by `HTTP2_POOL_KEY_BUF`
    /// so `BackendCapabilityRegistry::get()` adds no per-request allocation.
    static CAPABILITY_KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(192));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolSupport {
    Unknown,
    Supported,
    Unsupported,
}

impl ProtocolSupport {
    #[inline]
    pub fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }
}

/// Merge a fresh protocol-probe classification with the previously cached
/// value.
///
/// When `preserve_previous` is set (transient DNS/connect/refused/timeout
/// failures), an existing classification is carried forward so a blip during
/// periodic refresh cannot wipe a proven `Supported` entry for up to the full
/// refresh interval.
///
/// A transient failure with **no** prior classification (or a prior `Unknown`)
/// still takes `probed`: there is no verdict to protect, and the first probe is
/// the only chance to record the definitive `Unsupported` that a backend which
/// simply does not speak the protocol should carry. Since the H3/QUIC "port has
/// no listener" case is indistinguishable from a connect timeout on the wire,
/// preserving `Unknown` there would leave every non-QUIC HTTPS backend
/// permanently unclassified.
///
/// Non-preserving probes (successful handshake, ALPN/protocol evidence that
/// the target lacks the protocol) always take `probed` as authoritative.
#[inline]
pub fn merge_protocol_probe_classification(
    previous: Option<ProtocolSupport>,
    probed: ProtocolSupport,
    preserve_previous: bool,
) -> ProtocolSupport {
    match previous {
        Some(previous) if preserve_previous && !matches!(previous, ProtocolSupport::Unknown) => {
            previous
        }
        _ => probed,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlainHttpCapabilities {
    pub h1: ProtocolSupport,
    pub h2_tls: ProtocolSupport,
    pub h3: ProtocolSupport,
    /// The `h2_tls` / `h1` verdicts were carried forward over the latest
    /// HTTP/2-over-TLS probe, which got no answer from the target (refused,
    /// timeout, DNS, port exhaustion, TLS setup). They still steer dispatch,
    /// so a transient blip does not wipe a working classification, but they
    /// no longer prove the TCP side serves: see
    /// [`Self::has_proven_tcp_fallback`]. Cleared by the next probe that gets
    /// an answer, and by request-path ALPN evidence.
    pub tcp_verdict_unconfirmed: bool,
}

impl PlainHttpCapabilities {
    /// Whether plain HTTPS to this target is proven to work over TCP (HTTP/2
    /// or HTTP/1.1) by the latest evidence, so the reqwest bridge is a usable
    /// fallback when native HTTP/3 fails. A verdict carried forward over an
    /// HTTP/2 probe that got no answer is not that proof: the TCP side may
    /// have stopped serving since it was last seen working.
    #[inline]
    pub fn has_proven_tcp_fallback(&self) -> bool {
        !self.tcp_verdict_unconfirmed && (self.h2_tls.is_supported() || self.h1.is_supported())
    }
}

impl Default for PlainHttpCapabilities {
    fn default() -> Self {
        Self {
            h1: ProtocolSupport::Unknown,
            h2_tls: ProtocolSupport::Unknown,
            h3: ProtocolSupport::Unknown,
            tcp_verdict_unconfirmed: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcTransportCapabilities {
    pub h2_tls: ProtocolSupport,
    pub h2c: ProtocolSupport,
}

impl Default for GrpcTransportCapabilities {
    fn default() -> Self {
        Self {
            h2_tls: ProtocolSupport::Unknown,
            h2c: ProtocolSupport::Unknown,
        }
    }
}

/// HTTP versions a target has actually served this gateway: a version is noted
/// when live traffic got an HTTP/1.1 answer or completed an HTTP/2 handshake,
/// or when a probe completed one.
///
/// Separate from the [`ProtocolSupport`] verdicts, which steer dispatch and say
/// what a target is expected to support: an unreachable target is probed as
/// `Unsupported`, and a plaintext one is `h1: Supported` by configuration,
/// before anything was sent. This is evidence for failure attribution only. A
/// request that needs a version the target has never served says nothing about
/// the target's health when it fails. A version the target has served before is
/// no excuse, so a target that has served both is always charged.
///
/// A target loses a version again when it gives a definite answer in another
/// protocol to an attempt that needed it ([`BackendCapabilityRegistry::note_http1_refusal`],
/// [`BackendCapabilityRegistry::note_http2_refusal`]), as after a redeployment
/// that changed what the address serves.
///
/// Kept apart from [`BackendCapabilityRecord`], which exists only for targets
/// enrolled for probing: a target found by service discovery or behind a remote
/// cluster has no record, and is judged by the same rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServedHttpVersions {
    /// The target has answered an HTTP/1.1 request, and has not refused one in
    /// another protocol since.
    pub http1: bool,
    /// The target has completed an HTTP/2 handshake, and has not refused one in
    /// another protocol since.
    pub http2: bool,
}

impl ServedHttpVersions {
    /// The target has answered HTTP/1.1 and has never completed an HTTP/2
    /// handshake.
    pub fn only_http1(self) -> bool {
        self.http1 && !self.http2
    }

    /// The target has completed an HTTP/2 handshake and has never answered
    /// HTTP/1.1.
    pub fn only_http2(self) -> bool {
        self.http2 && !self.http1
    }
}

/// Stored form of [`ServedHttpVersions`]: when each version was last shown, in
/// [`BackendCapabilityRegistry::http_evidence_tick`]s, or 0 for a version the
/// target does not serve as far as is known.
///
/// The time orders a refusal against a newer handshake. Connections to one
/// target end in any order, and a pooled one is noted only when it is opened, so
/// a late refusal that erased a newer handshake would not be corrected for as
/// long as that connection lives.
#[derive(Debug, Default)]
struct HttpEvidence {
    http1: AtomicU64,
    http2: AtomicU64,
}

impl HttpEvidence {
    fn shown_at(&self, version: HttpEvidenceVersion) -> &AtomicU64 {
        match version {
            HttpEvidenceVersion::Http1 => &self.http1,
            HttpEvidenceVersion::Http2 => &self.http2,
        }
    }

    fn note(&self, version: HttpEvidenceVersion, now: u64) {
        self.shown_at(version).fetch_max(now, Ordering::Relaxed);
    }

    /// Forget `version` unless the target has shown it since `attempt_started`.
    /// `true` when this call is the one that forgot it.
    ///
    /// The swap decides, not the read before it: of several attempts that meet
    /// the same change at once, exactly one gets `true`, and a handshake noted
    /// in the meantime is newer and wins.
    fn refuse(&self, version: HttpEvidenceVersion, attempt_started: u64) -> bool {
        let shown_at = self.shown_at(version);
        let last = shown_at.load(Ordering::Relaxed);
        last != 0
            && last < attempt_started
            && shown_at
                .compare_exchange(last, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    fn served(&self) -> ServedHttpVersions {
        ServedHttpVersions {
            http1: self.http1.load(Ordering::Relaxed) != 0,
            http2: self.http2.load(Ordering::Relaxed) != 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum HttpEvidenceVersion {
    Http1,
    Http2,
}

/// Most targets the registry holds [`ServedHttpVersions`] for. Concurrent first
/// notes may exceed it by the number of threads that make them.
///
/// A target beyond it is not noted. It stays a target that has shown nothing:
/// refused, timed-out and certificate failures count against it as always, and
/// so does a plain HTTP/1.1 request it drops, but a gRPC or WebSocket request it
/// drops counts against nobody. Targets already noted keep their evidence, so a
/// full map never changes how a known target is judged. Room comes back when
/// service discovery withdraws targets and with every capability refresh, and
/// the next connection to an unnoted target then notes it.
pub const MAX_HTTP_EVIDENCE_TARGETS: usize = 65_536;

/// The `host|port` part of a capability key. The host cannot contain a raw
/// `|`: [`append_pool_key_component`] escapes it.
fn capability_key_address(key: &str) -> &str {
    let after_scheme = key.split_once('|').map_or(key, |(_, rest)| rest);
    let end = after_scheme
        .match_indices('|')
        .nth(1)
        .map_or(after_scheme.len(), |(index, _)| index);
    &after_scheme[..end]
}

/// `host` and `port` as [`capability_key_address`] returns them.
fn capability_address(host: &str, port: u16) -> String {
    let mut address = String::with_capacity(host.len() + 6);
    append_pool_key_component(&mut address, host);
    let _ = write!(address, "|{port}");
    address
}

#[derive(Debug, Clone)]
pub struct BackendCapabilityRecord {
    pub plain_http: PlainHttpCapabilities,
    pub grpc_transport: GrpcTransportCapabilities,
    pub hbone: ProtocolSupport,
    pub last_probe_at_unix_secs: u64,
    pub last_probe_error: Option<String>,
}

impl Default for BackendCapabilityRecord {
    fn default() -> Self {
        Self {
            plain_http: PlainHttpCapabilities::default(),
            grpc_transport: GrpcTransportCapabilities::default(),
            hbone: ProtocolSupport::Unknown,
            last_probe_at_unix_secs: now_unix_secs(),
            last_probe_error: None,
        }
    }
}

/// Pre-probe view of one registry entry, taken by
/// [`BackendCapabilityRegistry::snapshot_for_probe`].
///
/// The same snapshot serves two roles, and that is the point: it is the
/// `previous` input to [`merge_protocol_probe_classification`] *and* the
/// compare expectation handed back to
/// [`BackendCapabilityRegistry::commit_probe`]. Reading the registry a second
/// time before the write-back would reintroduce the race this type exists to
/// close — the merge would reason about one version while the commit compared
/// against another.
///
/// Holding the strong `Arc` for the whole probe window is load-bearing, not
/// incidental: every registry mutation publishes a **freshly allocated** `Arc`
/// (`upsert`, `mark_h3_unsupported`, `mark_h2_tls_unsupported`,
/// `mark_hbone_unsupported` all build a new record and replace the slot), so
/// pointer identity is a valid version token — and because this snapshot keeps
/// the old allocation alive, the allocator cannot recycle its address for a
/// newer record. That rules out ABA on the token.
///
/// A live-learning call that finds nothing to change (e.g. `mark_h3_unsupported`
/// on an already-`Unsupported` entry) leaves the `Arc` in place and therefore
/// does *not* invalidate an in-flight probe: no state changed, so there is
/// nothing for the probe to clobber.
#[derive(Debug, Clone, Default)]
pub struct BackendCapabilitySnapshot {
    previous: Option<Arc<BackendCapabilityRecord>>,
}

impl BackendCapabilitySnapshot {
    /// The record observed before the probe started, or `None` when the key
    /// was vacant (first classification of a newly configured target).
    #[inline]
    pub fn previous(&self) -> Option<&BackendCapabilityRecord> {
        self.previous.as_deref()
    }

    /// Whether the key was vacant when the snapshot was taken.
    #[inline]
    pub fn was_vacant(&self) -> bool {
        self.previous.is_none()
    }
}

/// Result of a [`BackendCapabilityRegistry::commit_probe`] write-back.
#[derive(Debug)]
pub enum CapabilityCommitOutcome {
    /// The probe result replaced exactly the snapshot it was computed against
    /// (or filled a key that was still vacant). Carries the record that is now
    /// published, so callers log and count committed state rather than a
    /// proposal.
    Committed(Arc<BackendCapabilityRecord>),
    /// A request-path live-learning downgrade — or a concurrent refresh —
    /// replaced or inserted the entry while the probe was in flight. The newer
    /// record wins and the probe result is discarded.
    RejectedStale,
    /// `retain_keys` pruned the key while the probe was in flight. The target
    /// is no longer active, so the probe result must not resurrect it.
    RejectedEvicted,
}

impl CapabilityCommitOutcome {
    #[inline]
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed(_))
    }

    /// Stable label for structured logs.
    #[inline]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Committed(_) => "committed",
            Self::RejectedStale => "stale_snapshot",
            Self::RejectedEvicted => "entry_evicted",
        }
    }
}

/// Why a [`StagedProbeCommit`] stopped accepting stages.
#[derive(Debug, Clone, Copy)]
enum StagedCommitLoss {
    Stale,
    Evicted,
}

impl StagedCommitLoss {
    #[inline]
    fn outcome(self) -> CapabilityCommitOutcome {
        match self {
            Self::Stale => CapabilityCommitOutcome::RejectedStale,
            Self::Evicted => CapabilityCommitOutcome::RejectedEvicted,
        }
    }
}

/// Chained compare-and-commit for one probe target whose result is published
/// in stages, opened by [`BackendCapabilityRegistry::begin_probe_commit`].
///
/// An HTTPS target is classified by two independent probes: HTTP/2 over TLS
/// (TCP) and HTTP/3 (QUIC). Against a backend with no QUIC listener the
/// HTTP/3 probe ends only when it times out, seconds after the HTTP/2 probe
/// answered. Holding the whole record until both finish kept every request
/// to that target on the `Unknown` path — reqwest instead of the direct
/// HTTP/2 or HTTP/1.1 pools — for that long after every start and reload. So
/// the refresh publishes the HTTP/2 verdict as soon as it has one (HTTP/3
/// left at its pre-probe value) and merges the HTTP/3 verdict in a second
/// commit.
///
/// Each stage is the same compare-and-commit as
/// [`BackendCapabilityRegistry::commit_probe`]; what the chain adds is the
/// expectation each stage is compared against:
///
/// - the first stage must replace exactly the pre-probe snapshot, which is
///   also the merge input the probes classified against;
/// - every later stage must replace exactly the record the previous stage
///   published.
///
/// A request-path downgrade (`mark_h3_unsupported`, `mark_h2_tls_unsupported`,
/// `mark_hbone_unsupported`), a concurrent refresh, or a `retain_keys`
/// eviction that lands anywhere between the pre-probe snapshot and the last
/// stage therefore breaks the chain exactly as it breaks a single
/// `commit_probe`: the newer record wins whichever field it touched.
///
/// "Exactly as" includes `commit_probe`'s one blind spot: an absent key has
/// no version. A first stage whose expectation is "vacant" commits whenever
/// the key is vacant at that moment, even if the target was inserted and
/// pruned, or simply left the config, during the probe; the next refresh's
/// `retain_keys` removes such an entry. Staging narrows that window (the
/// first stage commits as soon as HTTP/2 answers) but does not close it.
///
/// A lost stage is final. Every later stage reports the same rejection
/// without touching the registry — it does not fall back to comparing
/// against an older expectation. That matters for a first probe: its opening
/// expectation is "vacant", so if a live insert beat the first stage and a
/// reload then pruned the key, a second stage compared against "vacant"
/// would re-add a target the config no longer references.
///
/// The cost of the stricter rule is deliberate and small: when a live
/// downgrade lands between the stages, the HTTP/3 verdict of this refresh is
/// dropped even if the downgrade touched only HTTP/2. HTTP/3 then keeps its
/// pre-probe value (`Unknown` on a first probe) until the next refresh, which
/// can only withhold native HTTP/3 dispatch, never grant it.
pub struct StagedProbeCommit<'a> {
    registry: &'a BackendCapabilityRegistry,
    key: &'a str,
    /// The record the next stage must replace. Holding this strong `Arc`
    /// keeps the allocation alive, so its address cannot be reused by a newer
    /// record while a stage is pending (see [`BackendCapabilitySnapshot`]).
    expected: BackendCapabilitySnapshot,
    lost: Option<StagedCommitLoss>,
    published_stages: u32,
}

impl StagedProbeCommit<'_> {
    /// The record the next stage is compared against: the pre-probe snapshot
    /// until a stage is published, then the record that stage published.
    ///
    /// Before the first stage this is also the probe's merge input, so the
    /// probe classifies against the very observation its first commit is
    /// compared with.
    #[inline]
    pub fn expected(&self) -> &BackendCapabilitySnapshot {
        &self.expected
    }

    /// How many stages this chain has published so far.
    #[inline]
    pub fn published_stages(&self) -> u32 {
        self.published_stages
    }

    /// Publish one stage.
    ///
    /// Commits `record` only while the entry is still the version
    /// [`Self::expected`] names; on success that expectation advances to the
    /// record just published. After any rejection the chain is closed and
    /// every later call returns the same rejection without reading or writing
    /// the registry.
    ///
    /// Cold path only, like [`BackendCapabilityRegistry::commit_probe`].
    pub fn commit(&mut self, record: BackendCapabilityRecord) -> CapabilityCommitOutcome {
        if let Some(lost) = self.lost {
            return lost.outcome();
        }
        let outcome = self
            .registry
            .commit_probe(self.key.to_string(), &self.expected, record);
        match &outcome {
            CapabilityCommitOutcome::Committed(published) => {
                self.expected = BackendCapabilitySnapshot {
                    previous: Some(Arc::clone(published)),
                };
                self.published_stages = self.published_stages.saturating_add(1);
            }
            CapabilityCommitOutcome::RejectedStale => {
                self.lost = Some(StagedCommitLoss::Stale);
            }
            CapabilityCommitOutcome::RejectedEvicted => {
                self.lost = Some(StagedCommitLoss::Evicted);
            }
        }
        outcome
    }
}

#[derive(Debug, Clone)]
pub struct BackendCapabilityProbeTarget {
    pub key: String,
    /// Proxy clone with `backend_host` / `backend_port` rebased to the probe
    /// target. Probe helpers that take `&Proxy` read `.backend_host` /
    /// `.backend_port` directly — no separate host/port fields needed.
    pub proxy: Proxy,
    /// Whether this target opts into gateway-to-mesh HBONE probing.
    pub hbone_hint: bool,
    /// Sidecar HBONE listener port for this target. Defaults to Istio 15008.
    pub hbone_port: u16,
    /// Outer HBONE dial host. Defaults to the target host; NodeWaypoint targets
    /// override it with the destination NodeWaypoint endpoint.
    pub hbone_dial_host: String,
    /// DestinationRule policy port for this target. The probe still dials
    /// `.proxy.backend_port`, but per-port keepalive policy may be keyed by the
    /// owning Service port when mesh targetPort remaps are in play.
    pub dispatch_policy_port: u16,
    /// Peer identity the HBONE probe handshake must pin
    /// (`mesh.hbone_peer_spiffe_id` override, else `mesh.spiffe_id`), mirroring
    /// the request path so a probe cannot classify a peer Supported under
    /// weaker verification than dispatch uses.
    pub hbone_expected_peer: Option<crate::identity::SpiffeId>,
}

impl BackendCapabilityProbeTarget {
    pub fn from_proxy(proxy: &Proxy, target: Option<&UpstreamTarget>) -> Self {
        let effective_proxy = target
            .map(|target| crate::proxy::resolve_effective_proxy_for_target(proxy, Some(target)));
        let key_proxy = effective_proxy
            .as_ref()
            .map_or(proxy, |proxy| proxy.as_ref());
        let mut probe_proxy = key_proxy.clone();
        let mut hbone_hint = false;
        let mut hbone_port = crate::modes::mesh::hbone::ISTIO_HBONE_PORT;
        let mut hbone_dial_host = probe_proxy.backend_host.clone();
        let mut dispatch_policy_port = key_proxy.backend_port;
        let mut hbone_expected_peer = None;
        if let Some(target) = target {
            probe_proxy.backend_host = target.host.clone();
            probe_proxy.backend_port = target.port;
            dispatch_policy_port = target.dispatch_policy_port();
            hbone_hint = crate::proxy::hbone_pool::target_hbone_enabled(target);
            hbone_port = crate::proxy::hbone_pool::target_hbone_port(target);
            match crate::proxy::hbone_pool::target_hbone_dial_host(target) {
                Ok(host) => hbone_dial_host = host.to_string(),
                Err(err) => {
                    tracing::debug!(
                        target_host = %target.host,
                        error = %err,
                        "Skipping HBONE capability probe: invalid mesh.hbone_dial_host tag"
                    );
                    hbone_hint = false;
                }
            }
            match crate::proxy::hbone_pool::target_expected_peer_spiffe(target) {
                Ok(peer) => hbone_expected_peer = peer,
                Err(err) => {
                    // A corrupt pinned identity must not be probed UNPINNED —
                    // skip HBONE probing entirely; dispatch fails the same tag
                    // closed per request.
                    tracing::debug!(
                        target_host = %target.host,
                        error = %err,
                        "Skipping HBONE capability probe: invalid mesh.spiffe_id tag"
                    );
                    hbone_hint = false;
                }
            }
        }
        let key = capability_key_for_proxy_target(key_proxy, target);
        Self {
            key,
            proxy: probe_proxy,
            hbone_hint,
            hbone_port,
            hbone_dial_host,
            dispatch_policy_port,
            hbone_expected_peer,
        }
    }

    #[inline]
    pub fn host(&self) -> &str {
        &self.proxy.backend_host
    }

    #[inline]
    pub fn port(&self) -> u16 {
        self.proxy.backend_port
    }

    #[inline]
    pub fn scheme(&self) -> BackendScheme {
        self.proxy.backend_scheme.unwrap_or(BackendScheme::Https)
    }
}

fn mark_record_h2_tls_unsupported(record: &mut BackendCapabilityRecord) {
    record.plain_http.h2_tls = ProtocolSupport::Unsupported;
    record.grpc_transport.h2_tls = ProtocolSupport::Unsupported;
    // Backend still speaks HTTPS over HTTP/1.1 — record that explicitly so
    // operators can see "h1 only" when eyeballing the registry.
    record.plain_http.h1 = ProtocolSupport::Supported;
    // A request just completed a TLS handshake over TCP: the TCP verdict is
    // current again.
    record.plain_http.tcp_verdict_unconfirmed = false;
    record.last_probe_at_unix_secs = now_unix_secs();
    record.last_probe_error = Some(
        "H2/TLS classified H1-only after ALPN-negotiated HTTP/1.1 on request path".to_string(),
    );
}

#[derive(Debug)]
pub struct BackendCapabilityRegistry {
    entries: DashMap<String, Arc<BackendCapabilityRecord>>,
    /// What each target has served ([`ServedHttpVersions`]), under the same key
    /// as `entries` and created when a version is first noted. Not a field of
    /// the record: a record inserted for a target without one would make the
    /// target's first full probe lose its commit.
    ///
    /// Bounded by the targets in use ([`Self::drop_unserved_http_evidence`],
    /// [`Self::forget_withdrawn_targets`]) and by [`MAX_HTTP_EVIDENCE_TARGETS`].
    http_evidence: DashMap<String, HttpEvidence>,
    /// Origin of the times in `http_evidence`.
    http_evidence_origin: Instant,
    http_evidence_limit: usize,
    /// The full map has been reported and has not been evicted from since.
    http_evidence_full: AtomicBool,
}

impl Default for BackendCapabilityRegistry {
    fn default() -> Self {
        Self {
            entries: DashMap::new(),
            http_evidence: DashMap::new(),
            http_evidence_origin: Instant::now(),
            http_evidence_limit: MAX_HTTP_EVIDENCE_TARGETS,
            http_evidence_full: AtomicBool::new(false),
        }
    }
}

impl BackendCapabilityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_shard_amount(shard_amount: usize) -> Self {
        Self {
            entries: DashMap::with_shard_amount(shard_amount),
            http_evidence: DashMap::with_shard_amount(shard_amount),
            ..Self::default()
        }
    }

    /// Hold evidence for at most `limit` targets instead of
    /// [`MAX_HTTP_EVIDENCE_TARGETS`], so a test can fill the map.
    #[doc(hidden)]
    pub fn with_http_evidence_limit_for_test(limit: usize) -> Self {
        Self {
            http_evidence_limit: limit,
            ..Self::default()
        }
    }

    /// Hot-path lookup. Builds the key in a thread-local buffer — no
    /// per-request `Proxy` clone and no per-request `String` allocation on
    /// repeat calls from the same thread.
    pub fn get(
        &self,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
    ) -> Option<Arc<BackendCapabilityRecord>> {
        CAPABILITY_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            write_capability_key(&mut buf, proxy, target);
            self.entries
                .get(buf.as_str())
                .map(|entry| entry.value().clone())
        })
    }

    /// Unconditional write. Used by tests and by callers that own the entry's
    /// lifecycle outright.
    ///
    /// The periodic/startup capability refresh must **not** use this: its
    /// read → probe → write sequence spans an await, so a blind write can
    /// overwrite a request-path downgrade learned during the probe. Use
    /// [`Self::begin_probe_commit`] there (or, for a single write-back,
    /// [`Self::snapshot_for_probe`] + [`Self::commit_probe`]).
    pub fn upsert(&self, key: String, record: BackendCapabilityRecord) {
        self.entries
            .entry(key)
            .and_modify(|entry| *entry = Arc::new(record.clone()))
            .or_insert_with(|| Arc::new(record));
    }

    /// Take the pre-probe snapshot for `key`.
    ///
    /// Cold path (once per target per refresh cycle). The returned snapshot is
    /// both the merge input and the compare expectation for
    /// [`Self::commit_probe`] — see [`BackendCapabilitySnapshot`] for why those
    /// must be the same observation.
    pub fn snapshot_for_probe(&self, key: &str) -> BackendCapabilitySnapshot {
        BackendCapabilitySnapshot {
            previous: self.entries.get(key).map(|entry| entry.value().clone()),
        }
    }

    /// Compare-and-commit a probe result against the snapshot it was computed
    /// from.
    ///
    /// The write lands only while the entry is still the exact version the
    /// probe merged against:
    ///
    /// - occupied, same `Arc` → replaced ([`CapabilityCommitOutcome::Committed`]);
    /// - occupied, different `Arc`, or occupied when the probe expected a
    ///   vacant key → the probe lost to a newer writer
    ///   ([`CapabilityCommitOutcome::RejectedStale`]);
    /// - vacant when the probe expected an entry → the key was pruned by
    ///   `retain_keys` ([`CapabilityCommitOutcome::RejectedEvicted`]);
    /// - vacant as expected → inserted.
    ///
    /// Losing is fail-closed by construction: any request-path live-learning
    /// mutation (`mark_h3_unsupported`, `mark_h2_tls_unsupported`,
    /// `mark_hbone_unsupported`) publishes a new `Arc`, so a stale probe cannot
    /// resurrect a capability the data path just proved broken — regardless of
    /// which field the live mutation touched. Rejected results are dropped, not
    /// retried: the live observation is strictly more recent evidence than the
    /// probe, and the next refresh cycle re-classifies from the new baseline.
    ///
    /// Cold path only — takes the key's `DashMap` shard entry lock. Never call
    /// this from ordinary request lookup; `get()` stays lock-light and
    /// allocation-free.
    pub fn commit_probe(
        &self,
        key: String,
        expected: &BackendCapabilitySnapshot,
        record: BackendCapabilityRecord,
    ) -> CapabilityCommitOutcome {
        let expected = expected.previous.as_ref();
        match self.entries.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                let unchanged = expected.is_some_and(|arc| Arc::ptr_eq(entry.get(), arc));
                if !unchanged {
                    // Either the observed version was replaced mid-probe, or
                    // the probe expected a vacant key and lost the insert race.
                    return CapabilityCommitOutcome::RejectedStale;
                }
                let committed = Arc::new(record);
                entry.insert(committed.clone());
                CapabilityCommitOutcome::Committed(committed)
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                if expected.is_some() {
                    // `retain_keys` pruned the key mid-probe. The target is no
                    // longer configured, so the probe must not re-add it.
                    return CapabilityCommitOutcome::RejectedEvicted;
                }
                let committed = Arc::new(record);
                entry.insert(committed.clone());
                CapabilityCommitOutcome::Committed(committed)
            }
        }
    }

    /// Open the staged write-back for one probe target.
    ///
    /// Takes the single pre-probe observation ([`Self::snapshot_for_probe`])
    /// and binds it to `key`, so the probe's merge input and the first
    /// stage's compare expectation cannot be two different reads. See
    /// [`StagedProbeCommit`] for how later stages are compared.
    ///
    /// Cold path (once per target per refresh cycle).
    pub fn begin_probe_commit<'a>(&'a self, key: &'a str) -> StagedProbeCommit<'a> {
        StagedProbeCommit {
            registry: self,
            key,
            expected: self.snapshot_for_probe(key),
            lost: None,
            published_stages: 0,
        }
    }

    pub fn get_by_key(&self, key: &str) -> Option<Arc<BackendCapabilityRecord>> {
        self.entries.get(key).map(|entry| entry.value().clone())
    }

    /// Downgrade the cached H3 classification for a backend target to
    /// `Unsupported` after an observed H3 connection / protocol failure.
    /// No-op when the target has no cached record (the next periodic refresh
    /// will classify it from scratch).
    ///
    /// Called from the proxy hot path after a 502 with a connection-class
    /// error from the native H3 backend pool, so subsequent requests skip
    /// the H3 pool and route via the cross-protocol bridge instead of
    /// repeatedly failing against a backend whose QUIC listener rolled back
    /// between refresh cycles.
    ///
    /// Also a no-op unless the record proves a current TCP fallback (`h2_tls`
    /// or `h1` `Supported`, and not carried forward over an HTTP/2 probe that
    /// got no answer: [`PlainHttpCapabilities::has_proven_tcp_fallback`]).
    /// The bridge is reqwest over TCP, so for an HTTP/3-only target the
    /// downgrade cannot help: it would turn one failed request (a stream
    /// reset, or a peer `H3_MESSAGE_ERROR`) into a `502` on every request
    /// until the next refresh. That includes a target that served TCP once
    /// and no longer answers on it. Such a target stays on HTTP/3 and the
    /// next request dials it again.
    pub fn mark_h3_unsupported(&self, proxy: &Proxy, target: Option<&UpstreamTarget>) {
        let key = capability_key_for_proxy_target(proxy, target);
        if let Some(mut entry) = self.entries.get_mut(&key)
            && !matches!(entry.plain_http.h3, ProtocolSupport::Unsupported)
            && entry.plain_http.has_proven_tcp_fallback()
        {
            let mut new_record = (**entry).clone();
            new_record.plain_http.h3 = ProtocolSupport::Unsupported;
            new_record.last_probe_at_unix_secs = now_unix_secs();
            new_record.last_probe_error =
                Some("H3 downgraded after connection/protocol failure on request path".to_string());
            *entry = Arc::new(new_record);
        }
    }

    /// Downgrade the cached H2/TLS classification for a backend target to
    /// `Unsupported` after observing an ALPN-driven HTTP/1.1 fallback
    /// (`Http2PoolError::BackendSelectedHttp1`).
    ///
    /// The direct H2 pool's per-key ALPN learning cache was removed in
    /// favor of this registry, so without this downgrade every subsequent
    /// request would re-attempt the direct H2 handshake, re-negotiate
    /// HTTP/1.1, and re-pay the fallback cost until the next 24 h refresh.
    /// Marking the backend Unsupported here makes subsequent requests go
    /// straight to reqwest. The gRPC h2 transport bucket is downgraded in
    /// lockstep since the same ALPN observation is the signal for both. If
    /// the target has no cached record yet, this creates an initial H1-only
    /// record only when a backend SNI override requires direct H2; ordinary
    /// non-SNI proxies keep the historical occupied-entry-only behavior so
    /// `mark_h3_unsupported` / `mark_hbone_unsupported` asymmetry does not
    /// spill into unrelated proxies that share the target key.
    ///
    /// Returns `true` when the registry was mutated (including creation of
    /// that initial H1-only record, and the confirmation of a TCP verdict
    /// marked `tcp_verdict_unconfirmed`) and `false` when the key was already
    /// marked H2/TLS-unsupported with a current TCP verdict.
    pub fn mark_h2_tls_unsupported(&self, proxy: &Proxy, target: Option<&UpstreamTarget>) -> bool {
        let key = capability_key_for_proxy_target(proxy, target);
        match self.entries.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                // Already H2/TLS-unsupported and the TCP verdict is current:
                // nothing to learn. An unconfirmed verdict still takes the
                // write, because this ALPN observation is fresh TCP evidence.
                if matches!(entry.get().plain_http.h2_tls, ProtocolSupport::Unsupported)
                    && matches!(
                        entry.get().grpc_transport.h2_tls,
                        ProtocolSupport::Unsupported
                    )
                    && !entry.get().plain_http.tcp_verdict_unconfirmed
                {
                    return false;
                }
                let mut new_record = (**entry.get()).clone();
                mark_record_h2_tls_unsupported(&mut new_record);
                entry.insert(Arc::new(new_record));
                true
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                if proxy.resolved_tls.sni.is_none() {
                    return false;
                }
                let mut new_record = BackendCapabilityRecord::default();
                mark_record_h2_tls_unsupported(&mut new_record);
                entry.insert(Arc::new(new_record));
                true
            }
        }
    }

    /// Downgrade the HBONE classification for a backend target after a live
    /// gateway-to-mesh tunnel failure. If no refresh record exists yet, insert
    /// an HBONE-only `Unsupported` record so cold-start live failures are
    /// cached immediately instead of redialing the same unavailable waypoint on
    /// every request until the next refresh.
    pub fn mark_hbone_unsupported(&self, proxy: &Proxy, target: Option<&UpstreamTarget>) {
        let key = capability_key_for_proxy_target(proxy, target);
        let error = Some("HBONE downgraded after tunnel failure on request path".to_string());
        match self.entries.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if matches!(entry.get().hbone, ProtocolSupport::Unsupported) {
                    return;
                }
                let mut new_record = (**entry.get()).clone();
                new_record.hbone = ProtocolSupport::Unsupported;
                new_record.last_probe_at_unix_secs = now_unix_secs();
                new_record.last_probe_error = error;
                entry.insert(Arc::new(new_record));
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(Arc::new(BackendCapabilityRecord {
                    hbone: ProtocolSupport::Unsupported,
                    last_probe_at_unix_secs: now_unix_secs(),
                    last_probe_error: error,
                    ..Default::default()
                }));
            }
        }
    }

    /// Note that a target answered an HTTP/1.1 request
    /// ([`ServedHttpVersions`]).
    ///
    /// Callers report it once per new backend connection, not per request: one
    /// lookup in the reused thread-local key buffer, and an insert only for the
    /// first version a target is seen to serve.
    pub fn note_http1_answer(&self, proxy: &Proxy, target: Option<&UpstreamTarget>) {
        self.note_http_version(proxy, target, HttpEvidenceVersion::Http1);
    }

    /// Note that a target completed an HTTP/2 handshake
    /// ([`ServedHttpVersions`]). Same rules as [`Self::note_http1_answer`].
    pub fn note_http2_handshake(&self, proxy: &Proxy, target: Option<&UpstreamTarget>) {
        self.note_http_version(proxy, target, HttpEvidenceVersion::Http2);
    }

    /// [`Self::note_http2_handshake`] for a probe, which already holds the
    /// target's key.
    pub fn note_http2_handshake_for_key(&self, key: &str) {
        self.note_http_version_for_key(key, HttpEvidenceVersion::Http2);
    }

    fn note_http_version(
        &self,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
        version: HttpEvidenceVersion,
    ) {
        CAPABILITY_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            write_capability_key(&mut buf, proxy, target);
            self.note_http_version_for_key(&buf, version);
        });
    }

    fn note_http_version_for_key(&self, key: &str, version: HttpEvidenceVersion) {
        let now = self.http_evidence_tick(Instant::now());
        if let Some(evidence) = self.http_evidence.get(key) {
            evidence.note(version, now);
            return;
        }
        // No shard guard is held here: `len` and `entry` take their own.
        if self.http_evidence.len() >= self.http_evidence_limit {
            if !self.http_evidence_full.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    limit = self.http_evidence_limit,
                    "Backend HTTP version evidence is full; new targets are not recorded until \
                     other targets are withdrawn or the next capability refresh, and their \
                     gRPC and WebSocket handshake failures do not count against them"
                );
            }
            return;
        }
        self.http_evidence
            .entry(key.to_string())
            .or_default()
            .note(version, now);
    }

    /// `at` as [`HttpEvidence`] stores it, never 0.
    fn http_evidence_tick(&self, at: Instant) -> u64 {
        let since_origin = at.saturating_duration_since(self.http_evidence_origin);
        u64::try_from(since_origin.as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    /// Note that a target answered an attempt that needed HTTP/1.1 in another
    /// protocol, on a connection opened at `attempt_started` or later.
    ///
    /// The target no longer counts as serving HTTP/1.1, unless it has answered
    /// an HTTP/1.1 request since `attempt_started`. Returns whether this call
    /// ended that evidence: the target stopped serving what it served before,
    /// and this is the one failure to charge for it. Any other caller, in
    /// parallel or later, gets `false`.
    ///
    /// Only for a definite answer: a closed, reset or silent connection says
    /// nothing. Error path only, one lookup.
    pub fn note_http1_refusal(
        &self,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
        attempt_started: Instant,
    ) -> bool {
        self.note_http_refusal(proxy, target, HttpEvidenceVersion::Http1, attempt_started)
    }

    /// Note that a target refused an attempt to open HTTP/2. Same rules as
    /// [`Self::note_http1_refusal`]; the next completed handshake makes it count
    /// as serving HTTP/2 again.
    pub fn note_http2_refusal(
        &self,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
        attempt_started: Instant,
    ) -> bool {
        self.note_http_refusal(proxy, target, HttpEvidenceVersion::Http2, attempt_started)
    }

    /// [`Self::note_http2_refusal`] for a probe, which already holds the
    /// target's key.
    pub fn note_http2_refusal_for_key(&self, key: &str, attempt_started: Instant) {
        self.note_http_refusal_for_key(key, HttpEvidenceVersion::Http2, attempt_started);
    }

    fn note_http_refusal(
        &self,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
        version: HttpEvidenceVersion,
        attempt_started: Instant,
    ) -> bool {
        CAPABILITY_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            write_capability_key(&mut buf, proxy, target);
            self.note_http_refusal_for_key(&buf, version, attempt_started)
        })
    }

    fn note_http_refusal_for_key(
        &self,
        key: &str,
        version: HttpEvidenceVersion,
        attempt_started: Instant,
    ) -> bool {
        self.http_evidence.get(key).is_some_and(|evidence| {
            evidence.refuse(version, self.http_evidence_tick(attempt_started))
        })
    }

    /// What the target has served so far. Error path only: read once after a
    /// dispatch or a handshake failed.
    pub fn served_http_versions(
        &self,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
    ) -> ServedHttpVersions {
        CAPABILITY_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            write_capability_key(&mut buf, proxy, target);
            self.served_http_versions_for_key(&buf)
        })
    }

    /// [`Self::served_http_versions`] by the target's key.
    pub fn served_http_versions_for_key(&self, key: &str) -> ServedHttpVersions {
        self.http_evidence
            .get(key)
            .map(|evidence| evidence.served())
            .unwrap_or_default()
    }

    pub fn retain_keys(&self, active_keys: &HashSet<String>) {
        self.entries.retain(|key, _| active_keys.contains(key));
    }

    /// Drop the evidence of targets that are neither enrolled for probing
    /// (`active_keys`) nor among `served`, the addresses that requests can
    /// currently be sent to. Runs with every capability refresh.
    ///
    /// Compared by address and not by key: a target keeps what it has shown
    /// when it leaves the probe set and stays in use, as when service discovery
    /// takes over an authored target.
    pub fn drop_unserved_http_evidence<'a>(
        &self,
        active_keys: &HashSet<String>,
        served: impl Iterator<Item = (&'a str, u16)>,
    ) {
        if self.http_evidence.is_empty() {
            return;
        }
        let enrolled: HashSet<&str> = active_keys
            .iter()
            .map(|key| capability_key_address(key))
            .collect();
        let served: HashSet<String> = served
            .map(|(host, port)| capability_address(host, port))
            .collect();
        self.retain_http_evidence(|address| enrolled.contains(address) || served.contains(address));
    }

    /// Forget what `withdrawn` targets have served, except those that are also
    /// in `served`. Service discovery calls this when it publishes a target
    /// set, so an address that is handed to another workload later starts
    /// without evidence.
    ///
    /// A dial that finishes after its target was withdrawn can note it again.
    /// That evidence goes with the next refresh unless the address is served
    /// again by then.
    pub fn forget_withdrawn_targets<'a>(
        &self,
        withdrawn: impl Iterator<Item = (&'a str, u16)>,
        served: impl Iterator<Item = (&'a str, u16)>,
    ) {
        if self.http_evidence.is_empty() {
            return;
        }
        let mut gone: HashSet<(&str, u16)> = withdrawn.collect();
        for address in served {
            if gone.is_empty() {
                break;
            }
            gone.remove(&address);
        }
        if gone.is_empty() {
            return;
        }
        let gone: HashSet<String> = gone
            .into_iter()
            .map(|(host, port)| capability_address(host, port))
            .collect();
        self.retain_http_evidence(|address| !gone.contains(address));
    }

    /// Keep the evidence of the targets whose `host|port` address passes `keep`.
    fn retain_http_evidence(&self, keep: impl Fn(&str) -> bool) {
        self.http_evidence
            .retain(|key, _| keep(capability_key_address(key)));
        if self.http_evidence.len() < self.http_evidence_limit {
            self.http_evidence_full.store(false, Ordering::Relaxed);
        }
    }

    /// Snapshot of every registry entry as `(key, record)` pairs.
    ///
    /// Consumed by the JWT-authenticated admin endpoint
    /// `GET /backend-capabilities` (see `src/admin/mod.rs` +
    /// `docs/admin_api.md`) and by test-side introspection. Not called
    /// on the hot path — allocates one `Vec` + clones every `Arc` — so
    /// request latency is unaffected.
    pub fn snapshot(&self) -> Vec<(String, Arc<BackendCapabilityRecord>)> {
        self.entries
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
}

/// Compute an owned capability key from a proxy + optional target. Cold path —
/// used once per unique probe target during setup. The request hot path should
/// go through `BackendCapabilityRegistry::get()` to reuse the thread-local
/// buffer.
pub fn capability_key_for_proxy_target(proxy: &Proxy, target: Option<&UpstreamTarget>) -> String {
    let mut buf = String::with_capacity(192);
    write_capability_key(&mut buf, proxy, target);
    buf
}

/// Compute an owned capability key from a proxy that already reflects its
/// target's host/port (i.e., a `BackendCapabilityProbeTarget.proxy`).
pub fn capability_key(proxy: &Proxy) -> String {
    capability_key_for_proxy_target(proxy, None)
}

/// Write the capability key into `buf`. Callers clear the buffer first if
/// they're reusing one (see `BackendCapabilityRegistry::get`).
///
/// Key shape:
/// `scheme|host|port|dns_override|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=static|hbone_port|hbone_dial_host|hbone_peer_spiffe`.
/// `|` delimiter matches the pool-key conventions in the rest of the code;
/// user/config-controlled components are escaped before separators are appended.
/// The HBONE fields are populated only when the upstream target opts into
/// HBONE; direct backend capability observations remain shared for ordinary
/// targets that use the same connection identity. Invalid HBONE metadata uses
/// raw tag values in the key so malformed secured targets do not reuse probe
/// results from a different waypoint or peer.
fn write_capability_key(buf: &mut String, proxy: &Proxy, target: Option<&UpstreamTarget>) {
    let scheme = proxy.backend_scheme.unwrap_or(BackendScheme::Https);
    let (host, port) = match target {
        Some(t) => (t.host.as_str(), t.port),
        None => (proxy.backend_host.as_str(), proxy.backend_port),
    };
    let hbone_key_fields = target
        .filter(|t| crate::proxy::hbone_pool::target_hbone_enabled(t))
        .map(|target| {
            let hbone_port = crate::proxy::hbone_pool::target_hbone_port(target);
            let hbone_dial_host = crate::proxy::hbone_pool::target_hbone_dial_host(target)
                .ok()
                .or_else(|| {
                    target
                        .tags
                        .get(crate::proxy::hbone_pool::HBONE_DIAL_HOST_TAG)
                        .map(String::as_str)
                });
            // The raw tag, borrowed: a valid SPIFFE ID renders exactly as the
            // tag it was parsed from, and an invalid one is keyed by its raw
            // value anyway, so parsing and re-rendering it here would only add
            // per-request allocations (issue #7166). Same precedence as
            // `hbone_pool::target_expected_peer_spiffe`.
            let hbone_peer_spiffe = target
                .tags
                .get(crate::proxy::hbone_pool::HBONE_PEER_SPIFFE_ID_TAG)
                .or_else(|| {
                    target
                        .tags
                        .get(crate::proxy::hbone_pool::MESH_SPIFFE_ID_TAG)
                })
                .map(String::as_str);
            (hbone_port, hbone_dial_host, hbone_peer_spiffe)
        });
    buf.push_str(scheme.to_scheme_str());
    buf.push('|');
    append_pool_key_component(buf, host);
    let _ = write!(buf, "|{port}|");
    append_optional_pool_key_component(buf, proxy.dns_override.as_deref());
    buf.push('|');
    crate::tls::backend::append_backend_tls_pool_key_fields(
        buf,
        &proxy.resolved_tls,
        proxy.resolved_tls.client_cert_path.as_deref(),
        proxy.resolved_tls.client_key_path.as_deref(),
        proxy.resolved_tls.verify_server_cert,
        None,
    );
    buf.push('|');
    if let Some((port, dial_host, peer_spiffe)) = hbone_key_fields {
        let _ = write!(buf, "{port}");
        buf.push('|');
        append_optional_pool_key_component(buf, dial_host);
        buf.push('|');
        append_optional_pool_key_component(buf, peer_spiffe);
    }
}

#[inline]
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub type SharedBackendCapabilityRegistry = Arc<BackendCapabilityRegistry>;

/// Outcome of a synchronous, coalesced capability refresh request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendCapabilityRefreshOutcome {
    /// This caller became the runner and executed at least one refresh pass.
    Ran,
    /// A refresh was already in flight; this caller coalesced and waited for
    /// the in-flight runner (including any re-drains triggered by coalesced
    /// `pending` flags) to finish.
    Joined,
}

/// Single-flight + coalesce guard for `refresh_backend_capabilities`.
///
/// Callers flip `pending` to request a refresh. The first caller also flips
/// `running` and receives a [`RefreshRunnerGuard`]; subsequent callers
/// observe [`RefreshRole::Joined`] — the running owner drains `pending` in
/// a loop and then uses a handoff-safe `try_finish()` that atomically
/// re-checks `pending` before releasing the runner role, so work queued
/// mid-finish cannot be orphaned.
///
/// Production ownership is detached: whoever wins [`RefreshRole::Runner`]
/// must `tokio::spawn` the drain loop and then either return (background
/// fire-and-forget) or join through [`Self::wait_until_idle`]. Dropping the
/// HTTP/admin/DP caller future therefore cannot cancel the runner. The
/// guard is last-resort RAII for when that detached task itself is cancelled
/// (runtime teardown): `Drop` never spawns, never panics, and restores a
/// coherent `running`/`pending` pair so a later [`Self::request`] can
/// acquire. If `pending` is still set, idle waiters are not signalled.
///
/// Invariants:
///
/// - At most one refresh runner in flight at any moment, plus at most one
///   coalesced pending rerun.
/// - If a caller sets `pending` after the running task's last
///   `take_pending()` but before the runner releases `running`, the
///   runner observes the new pending flag in `try_finish()` and
///   re-acquires the runner role itself — no silent work loss.
/// - Cancelling a user/admin caller cannot leave `running=true` without a
///   live owner, because that caller does not own the runner future.
/// - Guard `Drop` cannot recursively spawn or re-arm across scheduler
///   threads during runtime teardown.
/// - Every `running`/`pending` operation is `SeqCst`, so the pair moves in
///   one total order. Release/Acquire would admit the store-buffer outcome
///   where a coalescing `request()` still sees `running == true` while the
///   finishing runner still sees `pending == false`, stranding
///   `running=false, pending=true` with no owner and parking every joiner
///   in `wait_until_idle`. See [`RefreshCoalescer::request`].
#[derive(Debug)]
pub struct RefreshCoalescer {
    running: AtomicBool,
    pending: AtomicBool,
    idle_notify: Notify,
}

/// Result of [`RefreshCoalescer::request`]. The `Runner` variant owns the
/// exclusive refresh loop; dropping it without [`RefreshRunnerGuard::disarm`]
/// releases that role.
#[must_use = "RefreshRole::Runner owns the refresh loop; dropping it releases the role"]
pub enum RefreshRole {
    /// This caller acquired exclusive runner ownership and must spawn the
    /// detached drain loop (then join via [`RefreshCoalescer::wait_until_idle`]
    /// if the caller needs to observe completion).
    Runner(RefreshRunnerGuard),
    /// A runner is already in flight; this request is queued as the single
    /// coalesced pending rerun.
    Joined,
}

impl fmt::Debug for RefreshRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runner(_) => f.debug_tuple("Runner").field(&"..").finish(),
            Self::Joined => f.write_str("Joined"),
        }
    }
}

impl RefreshRole {
    pub fn is_runner(&self) -> bool {
        matches!(self, Self::Runner(_))
    }
}

/// RAII owner of the coalescer's exclusive runner role.
///
/// Production runners live in a detached Tokio task, so user/admin
/// cancellation does not drop this guard. `Drop` is the last-resort
/// coherent release when that task is cancelled or the runtime is
/// torn down: it never calls `tokio::spawn`, never re-arms a
/// continuation, and cannot panic for lack of a runtime context.
pub struct RefreshRunnerGuard {
    coalescer: Arc<RefreshCoalescer>,
    active: bool,
}

impl fmt::Debug for RefreshRunnerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshRunnerGuard")
            .field("active", &self.active)
            .field("runner_is_active", &self.coalescer.runner_is_active())
            .field("has_pending_refresh", &self.coalescer.has_pending_refresh())
            .finish_non_exhaustive()
    }
}

impl RefreshRunnerGuard {
    fn new(coalescer: Arc<RefreshCoalescer>) -> Self {
        Self {
            coalescer,
            active: true,
        }
    }

    /// Mark this guard as no longer owning the runner role. Call after a
    /// successful [`RefreshCoalescer::try_finish`] that released `running`.
    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RefreshRunnerGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        tracing::debug!("backend capability refresh runner cancelled");
        // Last-resort release only. `try_finish` is sync on the owner task
        // and cannot be cancelled mid-function, so a live guard here still
        // uniquely owns `running`. `SeqCst` for the same store-buffer
        // reason as `try_finish` (see `RefreshCoalescer::request`): under
        // Release/Acquire a concurrent `request()` could coalesce onto this
        // dying runner while this load still missed its `pending` store,
        // leaving `running=false, pending=true` *and* signalling idle.
        // Leave `pending` set (and do not signal idle) when a coalesced
        // rerun is queued so joiners cannot observe a false idle; the next
        // `request()` acquires the role and drains it.
        self.coalescer.running.store(false, Ordering::SeqCst);
        if !self.coalescer.pending.load(Ordering::SeqCst) {
            self.coalescer.signal_idle();
        }
    }
}

thread_local! {
    static AFTER_IDLE_WAIT_REGISTERED: RefCell<Option<Arc<dyn Fn() + 'static>>> =
        const { RefCell::new(None) };
}

fn observe_idle_wait_registered() {
    let callback = AFTER_IDLE_WAIT_REGISTERED.with(|hook| hook.borrow().clone());
    if let Some(callback) = callback {
        callback();
    }
}

/// Install a callback that runs after `wait_until_idle` registers on
/// `Notify` and before it re-reads `running`/`pending`.
///
/// Production never installs this. External tests use it to prove an idle
/// transition in that window cannot be lost. The wait path is not on the
/// proxy hot path; the extra thread-local load is a no-op unless a test
/// armed a hook.
#[doc(hidden)]
pub fn install_idle_wait_observe_hook(hook: Option<Arc<dyn Fn() + 'static>>) {
    AFTER_IDLE_WAIT_REGISTERED.with(|cell| {
        *cell.borrow_mut() = hook;
    });
}

impl Default for RefreshCoalescer {
    fn default() -> Self {
        Self {
            running: AtomicBool::new(false),
            pending: AtomicBool::new(false),
            idle_notify: Notify::new(),
        }
    }
}

impl RefreshCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark refresh work as needed.
    ///
    /// Both steps are `SeqCst`. Release/Acquire is *not* sufficient here:
    /// this store-then-RMW pairs with `try_finish`'s store-then-load across
    /// two different locations (the classic store-buffer shape), and under
    /// Release/Acquire the outcome "requester's `running` swap still reads
    /// `true`" *and* "finisher's `pending` load still reads `false`" is
    /// permitted (and reachable on x86, where the finisher's plain
    /// `running` store can sit in the store buffer while its `pending` load
    /// issues early). That outcome strands `running == false, pending ==
    /// true` with no owner: the requester coalesced onto a runner that has
    /// already exited, and every joiner parks in [`Self::wait_until_idle`]
    /// until some unrelated later `request()` happens to drain it. A single
    /// total order over all four operations forbids it — if the swap reads
    /// `true` it precedes the finisher's `running` store, so the requester's
    /// `pending` store precedes the finisher's `pending` load.
    ///
    /// This path is cold (config reload, admin refresh, DP push, the
    /// periodic tick), never per-request, so the fence is free.
    ///
    /// Returns [`RefreshRole::Runner`] if this caller now owns the exclusive
    /// runner role, or [`RefreshRole::Joined`] if an existing runner will
    /// absorb this request as the single coalesced pending rerun.
    pub fn request(self: &Arc<Self>) -> RefreshRole {
        self.pending.store(true, Ordering::SeqCst);
        if !self.running.swap(true, Ordering::SeqCst) {
            RefreshRole::Runner(RefreshRunnerGuard::new(Arc::clone(self)))
        } else {
            RefreshRole::Joined
        }
    }

    /// Consume one pending flag. Returns `true` when a refresh should run,
    /// `false` when the inner drain loop has caught up.
    ///
    /// `SeqCst` so this take joins the same total order as `request`,
    /// `try_finish`, and the last-resort guard `Drop`; the whole
    /// `running`/`pending` state machine is sequentially consistent and can
    /// be reasoned about as a single interleaving.
    pub fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::SeqCst)
    }

    /// Attempt to release the runner role. Returns `true` if the caller is
    /// truly done and should exit; `false` if a concurrent `request()`
    /// queued work during the finish window and the caller has re-acquired
    /// the runner role (must loop back to `take_pending()`).
    ///
    /// Guarantees no orphaned `pending` flag: every path leaves either
    /// `running=false, pending=false` (truly idle), or `running=true` with
    /// this detached runner still responsible for draining. All three
    /// operations are `SeqCst` — see [`Self::request`] for why the
    /// store-then-load here cannot be Release/Acquire without admitting a
    /// stranded `running=false, pending=true` state.
    pub fn try_finish(&self) -> bool {
        // Release the runner role. Any concurrent `request()` from here
        // onward sees `running=false` and becomes a fresh runner, so the
        // only race is with a caller that already passed its
        // `running.swap` *before* this store (i.e. coalesced while we
        // were still running). The `SeqCst` total order guarantees such a
        // caller's `pending` store is visible to the load below.
        self.running.store(false, Ordering::SeqCst);
        if !self.pending.load(Ordering::SeqCst) {
            return true;
        }
        // Pending is set and we just cleared `running`. Try to re-acquire
        // the runner role. `swap` returns the old value:
        // - old was `false` (we set it true): WE re-acquired → return
        //   `false` so the caller loops back and drains.
        // - old was `true` (a fresh `request()` already became the new
        //   runner): they own the drain → return `true` so the caller
        //   exits cleanly.
        self.running.swap(true, Ordering::SeqCst)
    }

    /// Wake waiters blocked on [`Self::wait_until_idle`].
    ///
    /// Uses `notify_waiters()`, which stores no permit — waiters must
    /// already be registered. [`Self::wait_until_idle`] registers before
    /// re-checking flags so this wakeup cannot be lost.
    pub fn signal_idle(&self) {
        self.idle_notify.notify_waiters();
    }

    /// True while a runner owns the refresh loop (`SeqCst`).
    pub fn runner_is_active(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// True when a coalesced rerun is queued (`SeqCst`).
    pub fn has_pending_refresh(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }

    /// Block until no refresh runner is active and no pending work remains.
    ///
    /// Registers the `Notify` waiter (via `Notified::enable`)
    /// *before* re-reading `running`/`pending`. `signal_idle`
    /// uses `notify_waiters()`, which stores no permit; registering first
    /// makes an idle transition in that window wake this waiter instead of
    /// stranding it. The re-read is `SeqCst`, joining the same total order
    /// as runner acquisition, pending take, finish, and last-resort guard
    /// `Drop`, so an observed `(running, pending) == (false, false)` is a
    /// state that really occurred rather than a per-location coincidence.
    pub async fn wait_until_idle(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            observe_idle_wait_registered();
            if !self.running.load(Ordering::SeqCst) && !self.pending.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

pub type SharedRefreshCoalescer = Arc<RefreshCoalescer>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::types::{
        AuthMode, BackendScheme, BackendTlsConfig, DispatchKind, Proxy, ResponseBodyMode,
    };
    use crate::time_compat::UtcTimestamp;

    fn minimal_proxy() -> Proxy {
        let now = UtcTimestamp::now();
        Proxy {
            labels: Default::default(),
            id: "p1".to_string(),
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
    fn registry_get_returns_none_before_upsert() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        assert!(registry.get(&proxy, None).is_none());
    }

    #[test]
    fn registry_upsert_stores_and_get_reads_same_key() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        let mut record = BackendCapabilityRecord::default();
        record.plain_http.h2_tls = ProtocolSupport::Supported;
        record.plain_http.h3 = ProtocolSupport::Supported;
        registry.upsert(key.clone(), record);

        let fetched = registry.get(&proxy, None).expect("entry should exist");
        assert!(fetched.plain_http.h2_tls.is_supported());
        assert!(fetched.plain_http.h3.is_supported());
        assert!(!fetched.plain_http.h1.is_supported());

        let by_key = registry.get_by_key(&key).expect("key lookup should work");
        assert!(by_key.plain_http.h2_tls.is_supported());
    }

    #[test]
    fn registry_upsert_overwrites_existing_entry() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);

        let mut first = BackendCapabilityRecord::default();
        first.plain_http.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key.clone(), first);

        let mut second = BackendCapabilityRecord::default();
        second.plain_http.h2_tls = ProtocolSupport::Unsupported;
        second.plain_http.h1 = ProtocolSupport::Supported;
        registry.upsert(key, second);

        let fetched = registry.get(&proxy, None).unwrap();
        assert!(!fetched.plain_http.h2_tls.is_supported());
        assert!(fetched.plain_http.h1.is_supported());
    }

    #[test]
    fn registry_retain_keys_prunes_inactive_entries() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        registry.upsert(key.clone(), BackendCapabilityRecord::default());

        let mut active = std::collections::HashSet::new();
        active.insert("some-other-key".to_string());
        registry.retain_keys(&active);

        assert!(registry.get(&proxy, None).is_none());
        assert!(registry.is_empty());
    }

    #[test]
    fn registry_mark_h3_unsupported_downgrades_supported_entry() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        let mut record = BackendCapabilityRecord::default();
        record.plain_http.h3 = ProtocolSupport::Supported;
        record.plain_http.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key, record);

        registry.mark_h3_unsupported(&proxy, None);

        let fetched = registry.get(&proxy, None).expect("entry must exist");
        assert_eq!(fetched.plain_http.h3, ProtocolSupport::Unsupported);
        assert!(
            fetched.last_probe_error.is_some(),
            "downgrade should stamp last_probe_error for operator visibility"
        );
        // H2 classification must NOT be affected — only H3 was observed broken.
        assert!(fetched.plain_http.h2_tls.is_supported());
    }

    #[test]
    fn registry_mark_h3_unsupported_is_noop_when_no_cached_entry() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        // No upsert — mark_h3_unsupported must not panic or create a phantom entry.
        registry.mark_h3_unsupported(&proxy, None);
        assert!(registry.get(&proxy, None).is_none());
    }

    #[test]
    fn registry_mark_h3_unsupported_is_idempotent() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        let mut record = BackendCapabilityRecord::default();
        record.plain_http.h3 = ProtocolSupport::Unsupported;
        registry.upsert(key, record);

        // Second downgrade should be a cheap no-op — no allocation, no replacement.
        registry.mark_h3_unsupported(&proxy, None);
        let fetched = registry.get(&proxy, None).unwrap();
        assert_eq!(fetched.plain_http.h3, ProtocolSupport::Unsupported);
    }

    #[test]
    fn registry_mark_h2_tls_unsupported_downgrades_both_h2_buckets() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        let mut record = BackendCapabilityRecord::default();
        record.plain_http.h2_tls = ProtocolSupport::Supported;
        record.plain_http.h3 = ProtocolSupport::Supported;
        record.grpc_transport.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key, record);

        assert!(registry.mark_h2_tls_unsupported(&proxy, None));

        let fetched = registry.get(&proxy, None).unwrap();
        assert_eq!(fetched.plain_http.h2_tls, ProtocolSupport::Unsupported);
        assert_eq!(fetched.grpc_transport.h2_tls, ProtocolSupport::Unsupported);
        assert_eq!(
            fetched.plain_http.h1,
            ProtocolSupport::Supported,
            "HTTPS still works, just over h1"
        );
        // H3 classification must NOT be affected — ALPN fallback is an
        // H2 observation, not an H3 observation.
        assert_eq!(fetched.plain_http.h3, ProtocolSupport::Supported);
        assert!(fetched.last_probe_error.is_some());
    }

    #[test]
    fn registry_mark_h2_tls_unsupported_creates_h1_only_entry_when_missing() {
        let registry = BackendCapabilityRegistry::new();
        let mut proxy = minimal_proxy();
        proxy.resolved_tls.sni = Some("backend.mesh.internal".to_string());
        assert!(registry.mark_h2_tls_unsupported(&proxy, None));

        let fetched = registry.get(&proxy, None).unwrap();
        assert_eq!(fetched.plain_http.h2_tls, ProtocolSupport::Unsupported);
        assert_eq!(fetched.grpc_transport.h2_tls, ProtocolSupport::Unsupported);
        assert_eq!(fetched.plain_http.h1, ProtocolSupport::Supported);
        assert!(fetched.last_probe_error.is_some());
    }

    #[test]
    fn registry_mark_h2_tls_unsupported_without_sni_is_noop_when_missing() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();

        assert!(!registry.mark_h2_tls_unsupported(&proxy, None));
        assert!(
            registry.get(&proxy, None).is_none(),
            "non-SNI vacant downgrades should not create a shared H1-only entry"
        );
    }

    #[test]
    fn probe_target_carries_hbone_hint_from_upstream_tags() {
        let proxy = minimal_proxy();
        let mut tags = std::collections::HashMap::new();
        tags.insert("mesh.hbone".to_string(), "true".to_string());
        tags.insert("mesh.hbone_port".to_string(), "16008".to_string());
        tags.insert("mesh.hbone_dial_host".to_string(), "10.9.0.7".to_string());
        let target = UpstreamTarget {
            host: "orders.default.svc.cluster.local".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags,
            locality: None,
            path: None,
        };

        let probe_target = BackendCapabilityProbeTarget::from_proxy(&proxy, Some(&target));

        assert!(probe_target.hbone_hint);
        assert_eq!(probe_target.hbone_port, 16008);
        assert_eq!(probe_target.hbone_dial_host, "10.9.0.7");
        assert_eq!(probe_target.host(), "orders.default.svc.cluster.local");
        assert_eq!(probe_target.port(), 8080);
        assert_eq!(
            probe_target.key,
            capability_key_for_proxy_target(&proxy, Some(&target))
        );

        let mut other_hbone_port = target.clone();
        other_hbone_port
            .tags
            .insert("mesh.hbone_port".to_string(), "15008".to_string());
        assert_ne!(
            capability_key_for_proxy_target(&proxy, Some(&target)),
            capability_key_for_proxy_target(&proxy, Some(&other_hbone_port)),
            "HBONE targets sharing the same app host:port must not share capability entries when sidecar ports differ"
        );

        let mut other_dial_host = target.clone();
        other_dial_host
            .tags
            .insert("mesh.hbone_dial_host".to_string(), "10.9.0.8".to_string());
        assert_ne!(
            capability_key_for_proxy_target(&proxy, Some(&target)),
            capability_key_for_proxy_target(&proxy, Some(&other_dial_host)),
            "HBONE targets sharing the same app host:port must not share capability entries when waypoint dial hosts differ"
        );

        let mut other_peer = target.clone();
        other_peer.tags.insert(
            "mesh.hbone_peer_spiffe_id".to_string(),
            "spiffe://cluster.local/ns/ferrum-system/sa/node-waypoint-b".to_string(),
        );
        assert_ne!(
            capability_key_for_proxy_target(&proxy, Some(&target)),
            capability_key_for_proxy_target(&proxy, Some(&other_peer)),
            "HBONE targets sharing the same app host:port must not share capability entries when pinned peer identities differ"
        );

        let mut direct_target = target.clone();
        direct_target.tags.clear();
        assert_ne!(
            capability_key_for_proxy_target(&proxy, Some(&target)),
            capability_key_for_proxy_target(&proxy, Some(&direct_target)),
            "HBONE opt-in must be part of the capability key"
        );
    }

    #[test]
    fn probe_target_rejects_empty_hbone_dial_host_override() {
        let proxy = minimal_proxy();
        let mut tags = std::collections::HashMap::new();
        tags.insert("mesh.hbone".to_string(), "true".to_string());
        tags.insert("mesh.hbone_dial_host".to_string(), " ".to_string());
        let target = UpstreamTarget {
            host: "orders.default.svc.cluster.local".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags,
            locality: None,
            path: None,
        };

        let probe_target = BackendCapabilityProbeTarget::from_proxy(&proxy, Some(&target));

        assert!(
            !probe_target.hbone_hint,
            "malformed dial host must skip HBONE probing so dispatch fails closed"
        );
        assert_eq!(probe_target.hbone_dial_host, proxy.backend_host);
    }

    #[test]
    fn registry_mark_hbone_unsupported_downgrades_supported_entry() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        let record = BackendCapabilityRecord {
            hbone: ProtocolSupport::Supported,
            plain_http: PlainHttpCapabilities {
                h2_tls: ProtocolSupport::Supported,
                ..PlainHttpCapabilities::default()
            },
            ..BackendCapabilityRecord::default()
        };
        registry.upsert(key, record);

        registry.mark_hbone_unsupported(&proxy, None);

        let fetched = registry.get(&proxy, None).unwrap();
        assert_eq!(fetched.hbone, ProtocolSupport::Unsupported);
        assert_eq!(
            fetched.plain_http.h2_tls,
            ProtocolSupport::Supported,
            "HBONE downgrade must not affect direct HTTPS capabilities"
        );
        assert!(fetched.last_probe_error.is_some());
    }

    #[test]
    fn registry_mark_hbone_unsupported_creates_entry_when_no_cached_record_exists() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        registry.mark_hbone_unsupported(&proxy, None);
        let fetched = registry
            .get(&proxy, None)
            .expect("live HBONE failure should create cached unsupported verdict");
        assert_eq!(fetched.hbone, ProtocolSupport::Unsupported);
        assert!(fetched.last_probe_error.is_some());
    }

    #[test]
    fn record_default_starts_with_no_probe_error() {
        // Regression guard: the periodic refresh path in
        // `probe_backend_capabilities` (src/proxy/mod.rs) constructs
        // `BackendCapabilityRecord::default()` per probe and only writes
        // to `last_probe_error` on genuine probe failure. If `Default`
        // ever started carrying a non-None error, every successful
        // refresh would leak a phantom error string into the admin
        // `GET /backend-capabilities` payload.
        let record = BackendCapabilityRecord::default();
        assert!(record.last_probe_error.is_none());
    }

    #[test]
    fn successful_refresh_clears_last_probe_error_after_h3_downgrade() {
        // Regression guard for the admin `last_probe_error` surface.
        //
        // Sequence:
        //   1. A request-path H3 failure stamps `last_probe_error` via
        //      `mark_h3_unsupported`.
        //   2. The next periodic refresh re-probes the backend and
        //      finds it healthy. The refresh path constructs a fresh
        //      `BackendCapabilityRecord::default()` (pre-cleared
        //      `last_probe_error`) and `upsert()`s it whole, replacing
        //      the prior record.
        //
        // The post-refresh entry must NOT carry the old error string.
        // If a future refactor switched `upsert` to a partial merge,
        // or made the refresh mutate the existing record in place
        // without explicitly clearing `last_probe_error`, operators
        // would see a stale "H3 downgraded after connection/protocol
        // failure" message indefinitely after the backend recovered —
        // that's the exact misleading-output regression we guard
        // against here.
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);

        let mut prior = BackendCapabilityRecord::default();
        prior.plain_http.h3 = ProtocolSupport::Supported;
        prior.plain_http.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key.clone(), prior);

        // Simulate a request-path H3 failure that downgrades H3 + stamps the error.
        registry.mark_h3_unsupported(&proxy, None);

        // Stamp a known-old `last_probe_at_unix_secs` into the downgraded
        // record so we can later assert the refresh advanced past it.
        // `now_unix_secs()` resolves to whole seconds, so two calls within
        // the same test run typically collapse to the same value — the
        // explicit `STALE_TS = 1` sentinel makes the timestamp-advance
        // invariant testable without sleeping for a full second.
        const STALE_TS: u64 = 1;
        let mut downgraded = (*registry.get(&proxy, None).expect("entry")).clone();
        assert!(
            downgraded.last_probe_error.is_some(),
            "precondition: downgrade must have stamped last_probe_error"
        );
        downgraded.last_probe_at_unix_secs = STALE_TS;
        registry.upsert(key.clone(), downgraded);

        // Simulate a successful periodic refresh: the refresh code
        // builds a fresh `BackendCapabilityRecord::default()` (whose
        // `last_probe_error` is already None and whose
        // `last_probe_at_unix_secs` comes from `now_unix_secs()`) and
        // upserts it whole.
        let mut refreshed = BackendCapabilityRecord::default();
        refreshed.plain_http.h3 = ProtocolSupport::Supported;
        refreshed.plain_http.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key, refreshed);

        let fetched = registry.get(&proxy, None).expect("entry must exist");
        assert!(
            fetched.last_probe_error.is_none(),
            "successful refresh must clear stale last_probe_error from prior downgrade"
        );
        // Timestamp-freshness invariant: a future refactor that mutates
        // the existing record in place to clear the error string but
        // forgets to update the timestamp (or vice versa) must fail this
        // test. `> STALE_TS` is sufficient — `now_unix_secs()` is
        // guaranteed to exceed `1` for any reasonable wall clock.
        assert!(
            fetched.last_probe_at_unix_secs > STALE_TS,
            "successful refresh must advance last_probe_at_unix_secs (was {STALE_TS}, now {})",
            fetched.last_probe_at_unix_secs,
        );
        assert_eq!(fetched.plain_http.h3, ProtocolSupport::Supported);
        assert_eq!(fetched.plain_http.h2_tls, ProtocolSupport::Supported);
    }

    #[test]
    fn successful_refresh_clears_last_probe_error_after_h2_tls_downgrade() {
        // Same regression intent as the H3 variant, but starting from an
        // ALPN-driven HTTP/1.1 fallback signal that landed via
        // `mark_h2_tls_unsupported`. A subsequent successful refresh
        // (backend now serving H2 again) must not leak the old
        // "H2/TLS downgraded after ALPN-negotiated HTTP/1.1" string out
        // through `GET /backend-capabilities`.
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);

        let mut prior = BackendCapabilityRecord::default();
        prior.plain_http.h2_tls = ProtocolSupport::Supported;
        prior.grpc_transport.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key.clone(), prior);

        registry.mark_h2_tls_unsupported(&proxy, None);

        // See `successful_refresh_clears_last_probe_error_after_h3_downgrade`
        // for the rationale behind the stale-timestamp sentinel.
        const STALE_TS: u64 = 1;
        let mut downgraded = (*registry.get(&proxy, None).expect("entry")).clone();
        assert!(downgraded.last_probe_error.is_some());
        downgraded.last_probe_at_unix_secs = STALE_TS;
        registry.upsert(key.clone(), downgraded);

        let mut refreshed = BackendCapabilityRecord::default();
        refreshed.plain_http.h2_tls = ProtocolSupport::Supported;
        refreshed.grpc_transport.h2_tls = ProtocolSupport::Supported;
        registry.upsert(key, refreshed);

        let fetched = registry.get(&proxy, None).expect("entry must exist");
        assert!(
            fetched.last_probe_error.is_none(),
            "successful refresh must clear stale last_probe_error from prior H2 downgrade"
        );
        assert!(
            fetched.last_probe_at_unix_secs > STALE_TS,
            "successful refresh must advance last_probe_at_unix_secs (was {STALE_TS}, now {})",
            fetched.last_probe_at_unix_secs,
        );
        assert_eq!(fetched.plain_http.h2_tls, ProtocolSupport::Supported);
        assert_eq!(fetched.grpc_transport.h2_tls, ProtocolSupport::Supported);
    }

    #[test]
    fn successful_refresh_from_clean_registry_has_no_probe_error() {
        // Sanity guard: a successful first refresh against a previously
        // unseen target must never invent a `last_probe_error`. Catches
        // the obvious regression of `Default` accidentally seeding the
        // field, or the refresh path stamping a default error message
        // even on success.
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);

        let mut refreshed = BackendCapabilityRecord::default();
        refreshed.plain_http.h2_tls = ProtocolSupport::Supported;
        refreshed.plain_http.h3 = ProtocolSupport::Supported;
        registry.upsert(key, refreshed);

        let fetched = registry.get(&proxy, None).expect("entry must exist");
        assert!(fetched.last_probe_error.is_none());
    }

    #[test]
    fn registry_retain_keys_keeps_active_entries() {
        let registry = BackendCapabilityRegistry::new();
        let proxy = minimal_proxy();
        let key = capability_key(&proxy);
        registry.upsert(key.clone(), BackendCapabilityRecord::default());

        let mut active = std::collections::HashSet::new();
        active.insert(key.clone());
        registry.retain_keys(&active);

        assert!(registry.contains_key(&key));
    }

    #[test]
    fn refresh_coalescer_first_request_becomes_runner() {
        let coalescer = Arc::new(RefreshCoalescer::new());
        let runner = coalescer.request();
        assert!(
            runner.is_runner(),
            "first request should transition to runner role"
        );
        let mut guard = match runner {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("first request should be runner"),
        };
        assert!(coalescer.take_pending());
        assert!(coalescer.try_finish());
        coalescer.signal_idle();
        guard.disarm();
    }

    #[test]
    fn refresh_coalescer_subsequent_request_coalesces() {
        let coalescer = Arc::new(RefreshCoalescer::new());
        let _runner = match coalescer.request() {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("first request should be runner"),
        };
        // Runner hasn't finished yet — a second request must NOT spawn a new
        // runner; instead the in-flight one will absorb via take_pending().
        assert!(matches!(coalescer.request(), RefreshRole::Joined));
        assert!(matches!(coalescer.request(), RefreshRole::Joined));
    }

    #[test]
    fn refresh_coalescer_drains_pending_requests_across_iterations() {
        let coalescer = Arc::new(RefreshCoalescer::new());
        let mut runner = match coalescer.request() {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("first request should be runner"),
        };
        // Simulate a runner loop:
        assert!(coalescer.take_pending(), "first drain sees pending=true");

        // While the refresh is "running", another caller arrives:
        assert!(
            matches!(coalescer.request(), RefreshRole::Joined),
            "coalesced call does not re-spawn"
        );

        // Runner's next iteration still sees pending.
        assert!(
            coalescer.take_pending(),
            "pending re-set during refresh must be observed"
        );
        // No more pending now.
        assert!(!coalescer.take_pending());
        assert!(coalescer.try_finish(), "idle runner finishes cleanly");
        runner.disarm();

        // After finish, a new request becomes a fresh runner.
        let next = coalescer.request();
        assert!(next.is_runner());
        let mut next = match next {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("after try_finish, next request is runner"),
        };
        assert!(coalescer.take_pending());
        assert!(coalescer.try_finish());
        coalescer.signal_idle();
        next.disarm();
    }

    #[test]
    fn refresh_coalescer_try_finish_detects_coalesced_mid_finish_request() {
        // Regression test for the handoff race: a caller that coalesced
        // between the runner's last `take_pending()` and its release of
        // the runner role must not be stranded.
        let coalescer = Arc::new(RefreshCoalescer::new());
        let mut runner = match coalescer.request() {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("initial runner"),
        };
        assert!(coalescer.take_pending(), "drain initial work");
        assert!(!coalescer.take_pending(), "no more work");

        // Simulate a caller that races the runner's finish: they set
        // `pending` and swap `running`, observing running=true (still set
        // by the current runner) and so coalesce.
        assert!(
            matches!(coalescer.request(), RefreshRole::Joined),
            "caller mid-finish coalesces with the running runner"
        );

        // Now the runner calls try_finish. It must observe the
        // just-coalesced pending flag and re-acquire the runner role
        // rather than leaving it stranded.
        assert!(
            !coalescer.try_finish(),
            "try_finish must not release when pending is set; it re-acquires the runner role"
        );
        assert!(
            coalescer.take_pending(),
            "re-acquired runner drains the coalesced pending flag"
        );
        assert!(!coalescer.take_pending(), "no further work");
        assert!(coalescer.try_finish(), "final try_finish releases cleanly");
        runner.disarm();
    }

    #[test]
    fn refresh_coalescer_try_finish_idle_case_exits_cleanly() {
        // Straight happy-path: no one queued work during the finish window,
        // so try_finish must release the runner role and return `true`.
        let coalescer = Arc::new(RefreshCoalescer::new());
        let mut runner = match coalescer.request() {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("first request should be runner"),
        };
        assert!(coalescer.take_pending());
        assert!(!coalescer.take_pending());
        assert!(coalescer.try_finish(), "idle try_finish exits cleanly");
        runner.disarm();
        // A fresh request is now a new runner (running is released).
        let next = coalescer.request();
        assert!(next.is_runner(), "after try_finish, next request is runner");
        let mut next = match next {
            RefreshRole::Runner(guard) => guard,
            RefreshRole::Joined => panic!("after try_finish, next request is runner"),
        };
        assert!(coalescer.take_pending());
        assert!(coalescer.try_finish());
        coalescer.signal_idle();
        next.disarm();
    }

    /// Stress test: race many `request()` calls against runner loops using
    /// `try_finish`. For every `request()` issued, at least one refresh
    /// must end up being counted — no pending flag may be orphaned.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn refresh_coalescer_no_orphaned_pending_under_contention() {
        use std::sync::atomic::AtomicU64;
        use std::sync::atomic::Ordering as AO;

        let coalescer = Arc::new(RefreshCoalescer::new());
        let refreshes = Arc::new(AtomicU64::new(0));
        let requests = Arc::new(AtomicU64::new(0));

        // Runner loop mimics `spawn_backend_capability_refresh`'s spawn
        // closure, with a lightweight "refresh" (just a counter bump).
        fn spawn_runner(
            coalescer: Arc<RefreshCoalescer>,
            refreshes: Arc<AtomicU64>,
            mut guard: RefreshRunnerGuard,
        ) -> tokio::task::JoinHandle<()> {
            tokio::spawn(async move {
                loop {
                    while coalescer.take_pending() {
                        refreshes.fetch_add(1, AO::Relaxed);
                        // Yield to give other tasks a chance to race.
                        tokio::task::yield_now().await;
                    }
                    if coalescer.try_finish() {
                        coalescer.signal_idle();
                        guard.disarm();
                        break;
                    }
                }
            })
        }

        let mut handles = Vec::new();
        // Many concurrent requesters.
        for _ in 0..64 {
            let coalescer = coalescer.clone();
            let requests = requests.clone();
            let refreshes = refreshes.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..50 {
                    requests.fetch_add(1, AO::Relaxed);
                    match coalescer.request() {
                        RefreshRole::Runner(guard) => {
                            spawn_runner(coalescer.clone(), refreshes.clone(), guard);
                        }
                        RefreshRole::Joined => {}
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // Let any in-flight runners drain.
        for _ in 0..50 {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        // After quiescence:
        // 1. No pending flag may remain set.
        // 2. No runner role may remain held (otherwise a late caller would
        //    coalesce forever).
        assert!(
            !coalescer.has_pending_refresh(),
            "pending flag leaked after quiescence"
        );
        assert!(
            !coalescer.runner_is_active(),
            "running flag leaked after quiescence"
        );
        // And: at least one refresh must have happened per requester
        // burst (coalescing allowed, but total loss of a flag is not).
        let r = refreshes.load(AO::Relaxed);
        let q = requests.load(AO::Relaxed);
        assert!(r >= 1, "no refreshes ran despite {q} requests");
        assert!(
            r <= q,
            "impossibly many refreshes ({r}) for {q} requests — sanity check"
        );
    }
}
