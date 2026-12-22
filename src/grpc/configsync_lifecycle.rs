//! Pure helpers for DP ConfigSync stream lifecycle policy.
//!
//! Kept free of gRPC/runtime I/O so unit tests can exercise silent-partition
//! thresholds, multi-CP backoff continuity, FULL_SNAPSHOT fencing, freshness
//! watermark monotonicity, subscription base gating, version negotiation,
//! delta-rejection divergence, and connection-state staleness preservation
//! without standing up a CP.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::fips::approved::Sha256;
use semver::Version;
use serde_json::Value;

use crate::FERRUM_VERSION;
use crate::config::types::GatewayConfig;
use crate::identity::{TrustBundle, TrustBundleSet as RuntimeTrustBundleSet};
use crate::time_compat::UtcTimestamp;
use crate::util::backoff::{BACKOFF_INITIAL_SECS, next_backoff_secs};

/// HTTP/2 PING interval on the DP→CP ConfigSync channel.
pub const CONFIGSYNC_HTTP2_KEEPALIVE_INTERVAL_SECS: u64 = 30;
/// HTTP/2 PING ack timeout on the DP→CP ConfigSync channel.
pub const CONFIGSYNC_HTTP2_KEEPALIVE_TIMEOUT_SECS: u64 = 10;
/// TCP keepalive idle probe interval for ConfigSync sockets.
pub const CONFIGSYNC_TCP_KEEPALIVE_SECS: u64 = 30;
/// CP application-level ConfigSync heartbeat interval.
pub const CONFIGSYNC_HEARTBEAT_INTERVAL_SECS: u64 = 60;
/// Reconnect when no ConfigSync message (including heartbeat) arrives within
/// this bound. Sized above the application heartbeat so healthy idle streams
/// are not treated as dead.
pub const CONFIGSYNC_MAX_SILENCE_SECS: u64 = 150;
/// Give up on a CP that has not answered `ConfigSync.Subscribe` within this
/// bound. The answer is the response head only; the snapshot follows as a
/// stream message under [`CONFIGSYNC_MAX_SILENCE_SECS`]. The CP builds the
/// snapshot before it answers, so this leaves room for a large configuration
/// and for many data planes reconnecting at once.
pub const CONFIGSYNC_SUBSCRIBE_ANSWER_TIMEOUT_SECS: u64 = 30;
/// While every configured CP reports an unavailable configuration source, a
/// multi-CP DP stays on one of them and re-probes the others this often
/// (issue #7639).
pub const CONFIGSYNC_SOURCE_REPROBE_SECS: u64 = 60;

/// Per-connection ConfigSync stream timing policy.
///
/// Production always uses [`ConfigSyncStreamTimings::production`], i.e. the
/// module constants above; the DP entry points that omit it default to exactly
/// that. Tests may pass a compressed bound so silent-partition failover is
/// provable inside bounded hosted CI without sleeping for production minutes.
///
/// The value is ordinary per-invocation state carried on the call stack — there
/// is no global, environment, or `cfg` override — so a test value has no path
/// into a production DP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigSyncStreamTimings {
    /// Reconnect when a stream delivers no message (config or heartbeat) for
    /// this long.
    pub max_silence: std::time::Duration,
    /// End the attempt when the CP has not answered `Subscribe` for this long.
    pub subscribe_answer: std::time::Duration,
    /// How long a multi-CP DP stays on a CP whose configuration source is
    /// unavailable, once every CP has reported the same, before it looks for a
    /// CP whose source has recovered (issue #7639).
    pub source_reprobe: std::time::Duration,
}

impl ConfigSyncStreamTimings {
    /// The shipped production policy.
    pub const fn production() -> Self {
        Self {
            max_silence: std::time::Duration::from_secs(CONFIGSYNC_MAX_SILENCE_SECS),
            subscribe_answer: std::time::Duration::from_secs(
                CONFIGSYNC_SUBSCRIBE_ANSWER_TIMEOUT_SECS,
            ),
            source_reprobe: std::time::Duration::from_secs(CONFIGSYNC_SOURCE_REPROBE_SECS),
        }
    }
}

impl Default for ConfigSyncStreamTimings {
    fn default() -> Self {
        Self::production()
    }
}

/// Maximum tolerated future clock skew (seconds) for admitting a CP-stamped
/// committed snapshot timestamp into freshness authority.
///
/// The freshness watermark ([`AppliedSnapshotAuthority::version`]) is entirely
/// CP-clock stamped (it tracks committed `GatewayConfig.loaded_at`). A CP whose
/// wall clock runs ahead would otherwise poison the monotonic watermark: once a
/// far-future stamp is admitted, every correct-clock failover CP carrying
/// genuinely newer config is fenced as "older than applied" until real wall
/// time catches up. To bound that, a committed stamp more than this far ahead of
/// the DP's own wall clock is treated as an implausibly-future (skewed or
/// hostile) stamp and refused — the DP fails closed, keeps last-known-good
/// config, and fails over, rather than silently clamping the untrusted timestamp
/// into authority.
///
/// 300s (5 minutes) matches the long-established Kerberos / JWT `iat`/`nbf`
/// leeway for tolerable NTP drift: generous enough that realistic DP↔CP clock
/// differences never false-reject a legitimate snapshot, tight enough that
/// watermark poisoning is bounded to at most one skew window.
pub const CONFIGSYNC_MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Bounded, material-free view of the last accepted CP-authoritative gateway
/// trust-bundle state used by older-cross-source snapshot equivalence.
///
/// Present fingerprints are SHA-256 digests of a canonical encoding; raw trust
/// material is never retained here and must never be logged.
///
/// Comparability rules for the identical-fallback exception:
/// - [`Self::Unknown`] is never comparable (including Unknown vs Unknown).
/// - [`Self::Absent`] is established only by an accepted explicit Clear.
/// - [`Self::Present`] is established only by an accepted explicit Replace.
/// - Empty/Unchanged side channels leave trust Unknown (or preserve prior
///   Unknown) and cannot establish complete-payload equivalence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayTrustEquivalenceState {
    /// Trust state has not been established by an accepted explicit Clear or
    /// Replace. Empty/Unchanged side channels and resource-delta-only authority
    /// construction leave trust here. Never treat as equivalent to Absent.
    Unknown,
    /// Explicit clear / absent CP-delivered gateway trust.
    Absent,
    /// Present CP-delivered gateway trust, compared by canonical fingerprint.
    Present { fingerprint: String },
}

impl GatewayTrustEquivalenceState {
    /// True when this state can participate in complete-payload equivalence.
    pub fn is_comparable(&self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Authoritative freshness watermark already established by this DP.
///
/// `version` is the monotonic high-water mark used to fence cross-source
/// FULL_SNAPSHOTs. It tracks committed GatewayConfig / accepted resource-delta
/// timestamps and never decreases on same-source recovery. It is `None` only
/// when an older authority was recorded without a comparable timestamp (should
/// not arise for newly committed applies that always carry `loaded_at`).
///
/// `gateway_trust` is the last accepted CP-authoritative trust equivalence view.
/// It starts as [`GatewayTrustEquivalenceState::Unknown`] until an accepted
/// explicit Clear or Replace establishes Absent/Present. It is refreshed on
/// FULL_SNAPSHOT applies and on accepted trust Replace/Clear updates (including
/// trust-only deltas) so the identical-fallback exception cannot compare against
/// a stale trust view after a later trust change. Empty/Unchanged side channels
/// never convert Unknown into Absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSnapshotAuthority {
    pub version: Option<UtcTimestamp>,
    pub source_cp_url: String,
    pub gateway_trust: GatewayTrustEquivalenceState,
}

/// Why an envelope version failed to reconcile with committed config freshness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionReconcileError {
    /// `ConfigUpdate.version` was not a parseable RFC3339 timestamp.
    UnparseableEnvelope,
    /// Envelope timestamp disagrees with the parsed snapshot's `loaded_at`.
    Inconsistent {
        envelope: UtcTimestamp,
        loaded_at: UtcTimestamp,
    },
}

/// Why a FULL_SNAPSHOT was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleSnapshotReject {
    /// Envelope/`loaded_at` could not be ordered safely; fail closed.
    UnparseableVersion,
    /// Envelope version disagreed with the snapshot body's `loaded_at`.
    InconsistentVersion {
        envelope: UtcTimestamp,
        loaded_at: UtcTimestamp,
    },
    /// A failover snapshot is older than the applied authority.
    OlderThanApplied {
        applied: UtcTimestamp,
        incoming: UtcTimestamp,
    },
    /// The committed stamp is implausibly far in the DP's future — a skewed or
    /// hostile CP clock. Admitting it would poison the monotonic freshness
    /// watermark, so it fails closed instead of being clamped into authority.
    ImplausiblyFutureStamp {
        committed: UtcTimestamp,
        now: UtcTimestamp,
        tolerance_secs: i64,
    },
}

/// Reconcile `ConfigUpdate.version` against the parsed snapshot's `loaded_at`.
///
/// Freshness must describe the committed GatewayConfig body, not an arbitrary
/// envelope string. On success returns the committed `loaded_at` (never a
/// fabricated timestamp). Inconsistent or unparseable inputs fail closed.
pub fn reconcile_snapshot_version(
    envelope_version: &str,
    loaded_at: UtcTimestamp,
) -> Result<UtcTimestamp, VersionReconcileError> {
    // Prefer exact CP stamp parity (`loaded_at.to_rfc3339()`), then accept
    // equivalent RFC3339 encodings of the same instant.
    if envelope_version == loaded_at.to_rfc3339() {
        return Ok(loaded_at);
    }
    // chrono-compatible strict RFC 3339 acceptance (issue #7419); an instant
    // outside UtcTimestamp's range is unparseable here and fails closed.
    let Some(envelope) = crate::time_compat::parse_rfc3339_chrono(envelope_version)
        .and_then(|parsed| parsed.to_utc_timestamp())
        .ok()
    else {
        return Err(VersionReconcileError::UnparseableEnvelope);
    };
    if envelope != loaded_at {
        return Err(VersionReconcileError::Inconsistent {
            envelope,
            loaded_at,
        });
    }
    Ok(loaded_at)
}

/// Monotonic max of an optional prior watermark and a newly committed stamp.
pub fn monotonic_watermark(prior: Option<UtcTimestamp>, committed: UtcTimestamp) -> UtcTimestamp {
    match prior {
        Some(prev) if prev > committed => prev,
        _ => committed,
    }
}

/// Compare two gateway snapshots by their effective serialized content.
///
/// CP-local `loaded_at` stamps are deliberately excluded: independently
/// polling CPs can produce identical snapshots with different timestamps.
/// Object keys are canonicalized recursively so map insertion order cannot
/// create a false mismatch; array order remains significant.
///
/// Plugins are compared as the source delivered them: when a document carries
/// `plugin_configs_before_local_injection` (a DP with a gateway SVID), that
/// recorded list stands in for the locally decorated `plugin_configs`. The
/// decoration is a function of those rows and the node's own SVID, and the
/// recorded rows are what later deltas are merged onto, so two documents with
/// the same source rows are equivalent and two whose source rows differ are
/// not, even when the decoration hides the difference (issue #7571).
///
/// This compares only `GatewayConfig` JSON. CP full snapshots deliver gateway
/// trust bundles exclusively through `ConfigUpdate.trust_bundles_json`, so
/// older-cross-source identical-fallback decisions must use
/// [`authoritative_snapshot_payload_matches`] instead.
pub fn gateway_config_content_matches(current: &GatewayConfig, incoming: &GatewayConfig) -> bool {
    let (Some(mut current), Some(mut incoming)) = (
        source_content_value(current),
        source_content_value(incoming),
    ) else {
        return false;
    };
    let Value::Object(current_object) = &mut current else {
        return false;
    };
    let Value::Object(incoming_object) = &mut incoming else {
        return false;
    };
    current_object.remove("loaded_at");
    incoming_object.remove("loaded_at");
    canonical_json_value(current) == canonical_json_value(incoming)
}

/// Serialized `config` with any recorded pre-decoration plugin list in place
/// of the decorated one. `None` when serialization fails.
fn source_content_value(config: &GatewayConfig) -> Option<Value> {
    let mut value = serde_json::to_value(config).ok()?;
    if let Some(source_plugin_configs) = config.plugin_configs_before_local_injection.as_deref() {
        let source_plugin_configs = serde_json::to_value(source_plugin_configs).ok()?;
        value
            .as_object_mut()?
            .insert("plugin_configs".to_string(), source_plugin_configs);
    }
    Some(value)
}

/// Build the bounded trust-equivalence view for an accepted explicit CP trust
/// material state.
///
/// `None` means explicitly cleared/absent CP trust (Clear), not an unestablished
/// Unknown side channel. Fingerprints are order-insensitive for federated
/// domains and certificate/JWT authority membership.
pub fn gateway_trust_equivalence_state(
    trust: Option<&RuntimeTrustBundleSet>,
) -> GatewayTrustEquivalenceState {
    match trust {
        None => GatewayTrustEquivalenceState::Absent,
        Some(trust) => GatewayTrustEquivalenceState::Present {
            fingerprint: fingerprint_runtime_trust_bundles(trust),
        },
    }
}

/// Resolve the trust equivalence state to record after an accepted FULL_SNAPSHOT.
///
/// `side_channel_trust` is `Some` for an accepted explicit Clear/Replace and
/// `None` for an empty/Unchanged side channel. Unchanged preserves any prior
/// remembered state; with no prior authority it remains
/// [`GatewayTrustEquivalenceState::Unknown`] and must never default to Absent.
pub fn resolve_authority_trust_after_snapshot(
    prior: Option<&AppliedSnapshotAuthority>,
    side_channel_trust: Option<GatewayTrustEquivalenceState>,
) -> GatewayTrustEquivalenceState {
    match side_channel_trust {
        Some(trust) => trust,
        None => prior
            .map(|authority| authority.gateway_trust.clone())
            .unwrap_or(GatewayTrustEquivalenceState::Unknown),
    }
}

/// Compare the complete authoritative ConfigSync snapshot payload.
///
/// Includes GatewayConfig content (excluding `loaded_at`) and the effective
/// CP gateway-trust state from the side channel. Fails closed when either side
/// is [`GatewayTrustEquivalenceState::Unknown`], when `incoming_trust` is
/// `None` (empty/unchanged side channel), or when comparison inputs
/// are otherwise unavailable. Unknown vs Unknown is not equivalence.
pub fn authoritative_snapshot_payload_matches(
    current_config: &GatewayConfig,
    current_trust: &GatewayTrustEquivalenceState,
    incoming_config: &GatewayConfig,
    incoming_trust: Option<&GatewayTrustEquivalenceState>,
) -> bool {
    let Some(incoming_trust) = incoming_trust else {
        return false;
    };
    if !current_trust.is_comparable() || !incoming_trust.is_comparable() {
        return false;
    }
    gateway_config_content_matches(current_config, incoming_config)
        && current_trust == incoming_trust
}

/// Record the last accepted CP gateway-trust equivalence view on authority.
///
/// No-op when authority has not been established yet. Callers must invoke this
/// after every accepted trust Replace/Clear (FULL_SNAPSHOT or trust-only DELTA)
/// so later identical-fallback comparisons stay synchronized. Pass only
/// comparable states from explicit Clear/Replace — never invent Absent from an
/// Unchanged side channel.
pub fn record_applied_gateway_trust(
    authority: &mut Option<AppliedSnapshotAuthority>,
    trust: GatewayTrustEquivalenceState,
) {
    if let Some(existing) = authority.as_mut() {
        existing.gateway_trust = trust;
    }
}

fn fingerprint_runtime_trust_bundles(trust: &RuntimeTrustBundleSet) -> String {
    let mut hasher = Sha256::new();
    hash_trust_bundle(&mut hasher, &trust.local);
    let mut federated_domains: Vec<_> = trust.federated.keys().collect();
    federated_domains.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    for domain in federated_domains {
        hasher.update(domain.as_str().as_bytes());
        hasher.update([0xff]);
        if let Some(bundle) = trust.federated.get(domain) {
            hash_trust_bundle(&mut hasher, bundle);
        }
    }
    hex::encode(hasher.finalize())
}

fn hash_trust_bundle(hasher: &mut Sha256, bundle: &TrustBundle) {
    hasher.update(bundle.trust_domain.as_str().as_bytes());
    hasher.update([0x00]);

    let mut authorities = bundle.x509_authorities.clone();
    authorities.sort_unstable();
    hasher.update((authorities.len() as u64).to_le_bytes());
    for der in authorities {
        hasher.update((der.len() as u64).to_le_bytes());
        hasher.update(&der);
    }

    let mut jwt_authorities = bundle.jwt_authorities.clone();
    jwt_authorities.sort_by(|left, right| {
        (&left.key_id, &left.public_key_pem).cmp(&(&right.key_id, &right.public_key_pem))
    });
    hasher.update((jwt_authorities.len() as u64).to_le_bytes());
    for jwt in jwt_authorities {
        hasher.update((jwt.key_id.len() as u64).to_le_bytes());
        hasher.update(jwt.key_id.as_bytes());
        hasher.update((jwt.public_key_pem.len() as u64).to_le_bytes());
        hasher.update(jwt.public_key_pem.as_bytes());
    }

    match bundle.refresh_hint_seconds {
        Some(hint) => {
            hasher.update([0x01]);
            hasher.update(hint.to_le_bytes());
        }
        None => hasher.update([0x00]),
    }
}

fn canonical_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(key, value)| (key, canonical_json_value(value)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(values) => {
            Value::Array(values.into_iter().map(canonical_json_value).collect())
        }
        other => other,
    }
}

/// Advance (or establish) freshness authority from a timestamp actually
/// committed into active config (full snapshot `loaded_at` or accepted
/// resource-delta `poll_timestamp` / resulting `loaded_at`).
///
/// The watermark is monotonic: same-source recovery that intentionally applies
/// an older body still keeps the highest known ordering for later cross-source
/// fencing. Source URL is always updated to the committing CP. Gateway-trust
/// equivalence state is preserved on existing authority (resource deltas do not
/// invent Clear/Absent); new authority starts with
/// [`GatewayTrustEquivalenceState::Unknown`] until an accepted explicit trust
/// Clear/Replace establishes a comparable state.
pub fn advance_authority_from_committed(
    authority: &mut Option<AppliedSnapshotAuthority>,
    source_cp_url: &str,
    committed: UtcTimestamp,
) {
    match authority {
        Some(existing) => {
            existing.version = Some(monotonic_watermark(existing.version, committed));
            existing.source_cp_url = source_cp_url.to_string();
        }
        None => {
            *authority = Some(AppliedSnapshotAuthority {
                version: Some(committed),
                source_cp_url: source_cp_url.to_string(),
                gateway_trust: GatewayTrustEquivalenceState::Unknown,
            });
        }
    }
}

/// True when an accepted non-empty resource delta should advance freshness.
///
/// Rejected deltas and empty / trust-only side-channel updates must not.
pub fn resource_delta_advances_authority(accepted: bool, was_empty: bool) -> bool {
    accepted && !was_empty
}

/// Canonical `(scheme, host, port)` identity of a configured CP endpoint URL.
///
/// Scheme and host are ASCII-lowercased; the port defaults per scheme when the
/// URL omits it. Path, query, and fragment are ignored so harmless equivalent
/// spellings (e.g. a trailing slash) do not read as distinct endpoints. Returns
/// `None` for a URL that cannot be canonicalized (unparseable, missing
/// scheme/host, or an unknown scheme without an explicit port) so the caller can
/// fail closed.
fn canonical_cp_endpoint(url: &str) -> Option<(String, String, u16)> {
    let uri = url.parse::<http::Uri>().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let host = uri.host()?.to_ascii_lowercase();
    let port = match uri.port_u16() {
        Some(port) => port,
        None => match scheme.as_str() {
            "https" | "grpcs" => 443,
            "http" | "grpc" => 80,
            // Unknown scheme with no explicit port: cannot canonicalize safely.
            _ => return None,
        },
    };
    Some((scheme, host, port))
}

/// True when two configured CP endpoint URLs address the same source.
///
/// Same-source detection gates whether a FULL_SNAPSHOT is a reconnect/recovery
/// (always accepted, monotonic watermark) or a cross-source failover candidate
/// (subject to stale-fencing). Comparing raw URL strings would treat harmless
/// equivalent spellings such as a trailing slash as cross-source and needlessly
/// fence them; canonicalizing to `(scheme, host, port)` avoids that while
/// keeping distinct schemes/hosts/ports distinct.
///
/// Fails closed for malformed input: if either URL cannot be canonicalized,
/// only a byte-identical spelling is treated as same-source, so a parse failure
/// can never merge two genuinely different endpoints into one.
pub fn cp_endpoints_same_source(a: &str, b: &str) -> bool {
    match (canonical_cp_endpoint(a), canonical_cp_endpoint(b)) {
        (Some(canonical_a), Some(canonical_b)) => canonical_a == canonical_b,
        _ => a == b,
    }
}

/// Refuse a committed snapshot stamp that is implausibly far in the DP's future.
///
/// A committed `loaded_at` more than [`CONFIGSYNC_MAX_FUTURE_SKEW_SECS`] ahead of
/// `now` indicates a skewed or hostile CP clock. Admitting it into the monotonic
/// freshness watermark would fence every correct-clock failover CP carrying
/// genuinely newer config until wall time caught up, so it fails closed. The
/// stamp is never clamped into authority — the caller terminates the stream and
/// fails over while last-known-good config keeps serving. Stamps at or behind
/// `now`, and stamps within tolerance, are admitted unchanged.
pub fn evaluate_snapshot_clock_skew(
    incoming_committed: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<(), StaleSnapshotReject> {
    if incoming_committed - now > ::time::SignedDuration::seconds(CONFIGSYNC_MAX_FUTURE_SKEW_SECS) {
        return Err(StaleSnapshotReject::ImplausiblyFutureStamp {
            committed: incoming_committed,
            now,
            tolerance_secs: CONFIGSYNC_MAX_FUTURE_SKEW_SECS,
        });
    }
    Ok(())
}

/// True only when the FULL_SNAPSHOT disposition actually depends on the
/// expensive complete-payload equivalence check.
///
/// The identical-payload exception is consulted by
/// [`evaluate_full_snapshot_authority`] in exactly one case: a cross-source
/// candidate (different CP than the applied authority) that is strictly older
/// than a parseable applied watermark. Every other case — no authority yet,
/// same-source reconnect, an authority with no comparable version, or an
/// incoming stamp at/after the applied watermark — is decided without the
/// exception, so the two canonical JSON conversions can be skipped (nit N1).
///
/// Fails closed: returns `false` (compute nothing / assume no match) whenever the
/// exception is not strictly required.
pub fn snapshot_requires_older_payload_exception(
    authority: Option<&AppliedSnapshotAuthority>,
    incoming_committed: UtcTimestamp,
    source_cp_url: &str,
) -> bool {
    let Some(authority) = authority else {
        return false;
    };
    if cp_endpoints_same_source(&authority.source_cp_url, source_cp_url) {
        return false;
    }
    let Some(applied) = authority.version else {
        return false;
    };
    incoming_committed < applied
}

/// Decide whether an incoming FULL_SNAPSHOT may replace the active config.
///
/// `incoming_committed` must already be the reconciled snapshot `loaded_at`
/// (see [`reconcile_snapshot_version`]). Returns the watermark to record after
/// a successful apply (monotonic vs any prior authority).
///
/// Rules:
/// - Same-source snapshots are always accepted (reconnect / recovery). The
///   recorded watermark stays monotonic even when the recovery body is older.
/// - Cross-source failover snapshots are fenced when a parseable applied
///   authority exists and the incoming committed stamp is strictly older,
///   unless the incoming snapshot's complete authoritative payload matches
///   the applied payload exactly (GatewayConfig content excluding `loaded_at`
///   plus effective CP gateway-trust state). Equivalent complete payloads
///   establish a safe delta base while the recorded watermark stays monotonic.
/// - With no applied authority (first snapshot) or an authority whose own
///   version is unknown, there is nothing to fence against, so the snapshot is
///   accepted and its committed stamp adopted.
pub fn evaluate_full_snapshot_authority(
    authority: Option<&AppliedSnapshotAuthority>,
    incoming_committed: UtcTimestamp,
    source_cp_url: &str,
    incoming_matches_applied_config: bool,
) -> Result<UtcTimestamp, StaleSnapshotReject> {
    let Some(authority) = authority else {
        return Ok(incoming_committed);
    };

    if cp_endpoints_same_source(&authority.source_cp_url, source_cp_url) {
        return Ok(monotonic_watermark(authority.version, incoming_committed));
    }

    let Some(applied) = authority.version else {
        return Ok(incoming_committed);
    };

    if incoming_committed < applied && !incoming_matches_applied_config {
        return Err(StaleSnapshotReject::OlderThanApplied {
            applied,
            incoming: incoming_committed,
        });
    }

    Ok(monotonic_watermark(Some(applied), incoming_committed))
}

/// How the ConfigSync stream must react to an incoming FULL_SNAPSHOT.
///
/// A fenced (older or unorderable cross-source) snapshot must **terminate** the
/// stream, not merely be skipped on a stream that keeps reading. Continuing
/// would let the same stale fallback CP's next DELTA apply against newer
/// config (issue #2970).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullSnapshotStreamDisposition {
    /// Apply the snapshot; adopt `version` as the new applied watermark once
    /// the apply succeeds.
    Apply { version: UtcTimestamp },
    /// Refuse the snapshot and terminate the stream so no later message from
    /// the same source can apply; the outer loop fails over with backoff.
    RefuseAndTerminate(StaleSnapshotReject),
}

/// Decide how the ConfigSync stream must react after version reconciliation.
pub fn full_snapshot_stream_disposition(
    authority: Option<&AppliedSnapshotAuthority>,
    incoming_committed: UtcTimestamp,
    source_cp_url: &str,
    incoming_matches_applied_config: bool,
) -> FullSnapshotStreamDisposition {
    match evaluate_full_snapshot_authority(
        authority,
        incoming_committed,
        source_cp_url,
        incoming_matches_applied_config,
    ) {
        Ok(version) => FullSnapshotStreamDisposition::Apply { version },
        Err(reject) => FullSnapshotStreamDisposition::RefuseAndTerminate(reject),
    }
}

/// Map a reconcile failure onto the stream-terminating refusal enum.
pub fn stale_reject_from_reconcile(err: VersionReconcileError) -> StaleSnapshotReject {
    match err {
        VersionReconcileError::UnparseableEnvelope => StaleSnapshotReject::UnparseableVersion,
        VersionReconcileError::Inconsistent {
            envelope,
            loaded_at,
        } => StaleSnapshotReject::InconsistentVersion {
            envelope,
            loaded_at,
        },
    }
}

/// How the stream must react when a FULL_SNAPSHOT fails parse/validate/apply.
///
/// An unusable FULL_SNAPSHOT is treated as an authoritative reload that did not
/// land. Keeping the stream open would let later deltas apply against a base
/// that missed those changes, so the subscription always terminates while the
/// last-known-good config keeps serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotFailureStreamDisposition {
    /// Terminate and reconnect so the next subscription must establish a fresh
    /// authoritative FULL_SNAPSHOT base before any DELTA can apply.
    TerminateAndReconnect,
}

/// Decide stream reaction for a refused/invalid/unusable FULL_SNAPSHOT.
///
/// Independent of whether an earlier base was accepted on this subscription —
/// mid-stream full-snapshot failures must not continue reading deltas.
pub fn snapshot_failure_stream_disposition(
    _subscription_base_applied: bool,
) -> SnapshotFailureStreamDisposition {
    SnapshotFailureStreamDisposition::TerminateAndReconnect
}

/// Per-subscription apply gating for FULL_SNAPSHOT vs DELTA.
///
/// Startup readiness (`startup_ready`) is intentionally separate: library/test
/// callers may omit that flag and skip startup-only wait/capability work, but
/// every new subscription still starts without a committed base and must accept
/// a FULL_SNAPSHOT before any DELTA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SubscriptionApplyState {
    /// True only after this subscription successfully accepted a FULL_SNAPSHOT.
    pub base_applied: bool,
}

impl SubscriptionApplyState {
    /// Every new ConfigSync subscription starts without a committed base.
    pub fn new() -> Self {
        Self {
            base_applied: false,
        }
    }

    /// Record that a FULL_SNAPSHOT was successfully accepted on this stream.
    pub fn note_full_snapshot_accepted(&mut self) {
        self.base_applied = true;
    }
}

/// Why a DELTA was refused before any apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaRefuse {
    /// No valid FULL_SNAPSHOT base has been committed on this subscription yet.
    BeforeSnapshotBase,
}

/// Each new subscription must accept exactly a valid FULL_SNAPSHOT base before
/// any DELTA can apply. A pre-snapshot DELTA must terminate without applying.
pub fn evaluate_delta_against_subscription_base(
    subscription_base_applied: bool,
) -> Result<(), DeltaRefuse> {
    if subscription_base_applied {
        Ok(())
    } else {
        Err(DeltaRefuse::BeforeSnapshotBase)
    }
}

/// Refuse a DELTA whose committed body timestamp predates the monotonic
/// authority watermark.
///
/// This check is required even after a FULL_SNAPSHOT was accepted on the
/// current subscription. An older, content-equivalent cross-source snapshot
/// may safely establish a base, but that must not authorize the fallback CP to
/// replay deltas from the history between that snapshot and the applied
/// watermark (an ABA rollback).
///
/// Deliberately source-blind: accepting a cross-source snapshot rewrites
/// `AppliedSnapshotAuthority::source_cp_url` to that CP, so exempting the
/// authority's own source would make this check inert in exactly the ABA case
/// it exists for. A CP that legitimately lags is fenced until it catches back
/// up, which is the fail-closed direction.
///
/// Only strictly older stamps are refused. Equal stamps, newer stamps, and an
/// authority with no established watermark proceed to the ordinary
/// subscription-base and parse/validate/apply gates.
pub fn evaluate_delta_authority(
    authority: Option<&AppliedSnapshotAuthority>,
    incoming_committed: UtcTimestamp,
) -> Result<(), StaleSnapshotReject> {
    let Some(applied) = authority.and_then(|authority| authority.version) else {
        return Ok(());
    };
    if incoming_committed < applied {
        return Err(StaleSnapshotReject::OlderThanApplied {
            applied,
            incoming: incoming_committed,
        });
    }
    Ok(())
}

/// CP-side coverage cursor for one ConfigSync Subscribe stream (issue #6163).
///
/// A tokio broadcast receiver that reports `Lagged` moves its cursor to the
/// OLDEST update still retained, not to the tail. The CP answers the lag with
/// a FULL_SNAPSHOT of the current config, so retained broadcasts that the
/// snapshot already contains can follow it. The DP's source-blind
/// [`evaluate_delta_authority`] fence refuses such a DELTA and terminates the
/// stream. The same race exists for the initial snapshot, because the
/// receiver is registered before the snapshot is loaded.
///
/// Coverage is proven by publication ORDER, never by committed timestamps: a
/// CP wall clock can step backwards, so a newer publication may carry an
/// older stamp. The cursor counts broadcast-channel positions relative to the
/// stream's subscription. The stream reads how many publications are queued
/// and loads the snapshot together, inside the CP publication gate that every
/// publisher holds across committing its config to the shared `ArcSwap` and
/// broadcasting it. No publication is half-done while the gate is held, so
/// the queued positions are exactly the publications the snapshot contains,
/// and every later position was committed after the load. Only the queued
/// positions are dropped; every later one is forwarded. The DP fence is
/// unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriberSnapshotCursor {
    next_position: u64,
    covered_until: u64,
}

impl SubscriberSnapshotCursor {
    /// Seed the cursor for a receiver subscribed at position 0. `queued` is
    /// the receiver's queued count read together with the initial snapshot
    /// load under the publication gate.
    pub fn new(queued: u64) -> Self {
        Self {
            next_position: 0,
            covered_until: queued,
        }
    }

    /// Consume the next delivered broadcast position. Returns whether the
    /// update is NOT covered by a snapshot this stream sent and must be
    /// forwarded.
    pub fn admit_next(&mut self) -> bool {
        let position = self.next_position;
        self.next_position = self.next_position.saturating_add(1);
        position >= self.covered_until
    }

    /// Account for `skipped` positions a `Lagged` receiver jumped over.
    pub fn record_lag(&mut self, skipped: u64) {
        self.next_position = self.next_position.saturating_add(skipped);
    }

    /// Record a lag-recovery FULL_SNAPSHOT. `queued` is the receiver's
    /// queued count read together with that snapshot's load under the
    /// publication gate. Monotonic: never lowers coverage.
    pub fn record_snapshot(&mut self, queued: u64) {
        self.covered_until = self
            .covered_until
            .max(self.next_position.saturating_add(queued));
    }

    /// Position of the next update the receiver will deliver.
    pub fn next_position(&self) -> u64 {
        self.next_position
    }

    /// First position not covered by a snapshot this stream sent.
    pub fn covered_until(&self) -> u64 {
        self.covered_until
    }
}

/// Why a non-empty DELTA must terminate the stream (issue #2394).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaRejectionKind {
    /// JSON body could not be classified — fail closed.
    ParseFailure,
    /// Trust side-channel was invalid — resource deltas must not continue.
    InvalidTrustSideChannel,
    /// Resource validation/apply rejected a non-empty delta.
    NonEmptyApplyRejected,
}

/// Stream reaction after a DELTA rejection. Always terminates so a later
/// partial delta cannot apply against the wrong base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaRejectionStreamDisposition {
    TerminateAndResync,
}

pub fn delta_rejection_stream_disposition(
    _kind: DeltaRejectionKind,
) -> DeltaRejectionStreamDisposition {
    DeltaRejectionStreamDisposition::TerminateAndResync
}

/// Bounded observability for ConfigSync delta-rejection divergence.
///
/// Dimensions are fixed (no resource IDs) so `/metrics` cardinality stays
/// bounded under hostile or malformed CP pushes.
#[derive(Debug, Default)]
pub struct ConfigSyncDivergenceMetrics {
    rejected_nonempty_deltas_total: AtomicU64,
    recoveries_total: AtomicU64,
    fenced_full_snapshots_total: AtomicU64,
    diverged: AtomicBool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSyncDivergenceMetricsSnapshot {
    pub rejected_nonempty_deltas_total: u64,
    pub recoveries_total: u64,
    pub fenced_full_snapshots_total: u64,
    pub diverged: bool,
}

impl ConfigSyncDivergenceMetrics {
    pub fn record_rejection(&self) {
        self.rejected_nonempty_deltas_total
            .fetch_add(1, Ordering::Relaxed);
        self.diverged.store(true, Ordering::Release);
    }

    /// Record a FULL_SNAPSHOT the DP fenced without applying
    /// (stale/older, unorderable/inconsistent, or an implausibly-future clock
    /// stamp). Fixed-cardinality operator signal for skew/hostile-CP fencing.
    /// Does not touch sticky `diverged`: fencing keeps last-known-good config
    /// and is a failover event, not a delta-rejection divergence.
    pub fn record_fenced_snapshot(&self) {
        self.fenced_full_snapshots_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Clear sticky divergence only after an authoritative FULL_SNAPSHOT is
    /// accepted. Increments the recovery counter when clearing an active
    /// diverged state.
    pub fn record_recovery_after_full_snapshot(&self) -> bool {
        let was_diverged = self.diverged.swap(false, Ordering::AcqRel);
        if was_diverged {
            self.recoveries_total.fetch_add(1, Ordering::Relaxed);
        }
        was_diverged
    }

    pub fn is_diverged(&self) -> bool {
        self.diverged.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> ConfigSyncDivergenceMetricsSnapshot {
        ConfigSyncDivergenceMetricsSnapshot {
            rejected_nonempty_deltas_total: self
                .rejected_nonempty_deltas_total
                .load(Ordering::Relaxed),
            recoveries_total: self.recoveries_total.load(Ordering::Relaxed),
            fenced_full_snapshots_total: self.fenced_full_snapshots_total.load(Ordering::Relaxed),
            diverged: self.is_diverged(),
        }
    }
}

/// Why peer Ferrum version negotiation failed (issue #2395).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionCompatError {
    /// Peer omitted its version entirely.
    Missing,
    /// Peer (or local) version is not valid SemVer.
    Malformed { peer: String },
    /// Parsed SemVer major/minor do not match.
    Incompatible { local: String, peer: String },
}

impl VersionCompatError {
    pub fn message(&self, local_role: &str, peer_role: &str, local_version: &str) -> String {
        match self {
            VersionCompatError::Missing => format!(
                "{peer_role} did not report its version. {local_role} is running Ferrum Edge v{local_version}. \
                 The CP and its data planes must run the same Ferrum Edge build; \
                 upgrade them together."
            ),
            VersionCompatError::Malformed { peer } => format!(
                "Unable to parse {peer_role} version for compatibility check \
                 ({local_role}={local_version}, {peer_role}={peer:?}). \
                 Versions must be valid SemVer (major.minor.patch with optional prerelease/build)."
            ),
            VersionCompatError::Incompatible { local, peer } => format!(
                "Version mismatch: {local_role} is v{local} but {peer_role} is v{peer:?}. \
                 The CP and its data planes must run the same Ferrum Edge build; \
                 upgrade them together."
            ),
        }
    }
}

/// MeshSubscribe peer version floor using SemVer.
///
/// ConfigSync does not use this check; it enforces the exact build identity
/// ([`check_config_sync_build_identity`]). MeshSubscribe keeps this coarser
/// floor, which rejects empty, unparseable, and different-major.minor
/// versions on CP admission and on every mesh config envelope, including
/// heartbeats. Passing it is not a support statement: the CP and its data
/// planes must run the same build, and mixed builds are unsupported.
pub fn check_peer_version_compatibility(
    local_version: &str,
    peer_version: &str,
) -> Result<(), VersionCompatError> {
    if peer_version.is_empty() {
        return Err(VersionCompatError::Missing);
    }

    let Ok(local) = Version::parse(local_version) else {
        return Err(VersionCompatError::Malformed {
            peer: peer_version.to_string(),
        });
    };
    let Ok(peer) = Version::parse(peer_version) else {
        return Err(VersionCompatError::Malformed {
            peer: peer_version.to_string(),
        });
    };

    if local.major != peer.major || local.minor != peer.minor {
        return Err(VersionCompatError::Incompatible {
            local: local_version.to_string(),
            peer: peer_version.to_string(),
        });
    }

    Ok(())
}

/// ConfigSync wire-protocol revision.
///
/// CP and DP must run the same build. The build does not embed a git commit,
/// so two builds that share a crate version are told apart only by this
/// revision: bump it on every change to the ConfigSync messages, frame
/// semantics, or the snapshot/delta JSON contract, even when the crate
/// version stays the same.
///
/// Revision 6: plugin triggers gained the `external_identity` and
/// `external_identity_authority` leaf predicates (GHSA-rxwj-x6c6-f4j5), which
/// a pre-change peer's closed `PluginTriggerMatch` refuses.
///
/// Revision 7: `PassiveHealthCheck` dropped the never-applied
/// `gateway_error_codes` and `split_external_local_origin_errors` fields and
/// now denies unknown fields, so a revision-6 peer's snapshot or delta that
/// carries either key no longer decodes.
///
/// Revision 8: every nested proxy/upstream/plugin-association object and
/// every native mesh resource object denies unknown fields (1.0 config
/// freeze), so a snapshot or delta member that a revision-7 peer tolerated as
/// ignorable now fails to decode.
///
/// Revision 9: the mesh VirtualService HTTP route binding
/// (`MeshVirtualServiceHttpRoutes`) gained `authorized_cross_namespace_targets`
/// (issue #7499), which a pre-change peer's closed binding refuses.
///
/// Revision 10: a mesh `Workload` gained `mesh_transport` (issue #7500),
/// which a pre-change peer's closed `Workload` refuses.
///
/// Revision 11: `GatewayConfig` gained `stream_tls_alpn_disabled_ports` for
/// Gateway API `TLSRoute` Terminate listeners, which a pre-change peer's
/// closed `GatewayConfig` refuses.
///
/// Revision 12: `ConfigUpdate` gained `config_source_stale_ms` (issue #7639),
/// the CP's configuration-source staleness, which the DP's
/// `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` bound and multi-CP failover now read.
pub const CONFIG_SYNC_PROTOCOL_REVISION: u32 = 12;

/// Leading text of every ConfigSync build-mismatch refusal. The DP recognises
/// the CP's `FAILED_PRECONDITION` Subscribe status by this prefix.
pub const CONFIG_SYNC_BUILD_MISMATCH_PREFIX: &str = "ConfigSync build mismatch";

/// Longest peer build identity echoed back in refusals and logs.
const MAX_PEER_BUILD_CHARS: usize = 128;

/// This build's ConfigSync identity: `<crate version>+configsync.r<revision>`.
///
/// The DP sends it on `SubscribeRequest` / `FullConfigRequest`, and the CP
/// stamps it on every `ConfigUpdate` (heartbeats included) and on
/// `FullConfigResponse`. Each side requires an exact match.
pub fn config_sync_build_identity() -> &'static str {
    static IDENTITY: LazyLock<String> = LazyLock::new(|| {
        let revision = CONFIG_SYNC_PROTOCOL_REVISION;
        format!("{FERRUM_VERSION}+configsync.r{revision}")
    });
    IDENTITY.as_str()
}

/// A ConfigSync peer reported a build identity other than this build's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildIdentityMismatch {
    /// The peer's reported identity, truncated for logging. Empty when the
    /// peer sent none.
    pub peer: String,
}

impl BuildIdentityMismatch {
    /// Operator-facing refusal naming both build identities.
    pub fn message(&self, local_role: &str, peer_role: &str) -> String {
        let local = config_sync_build_identity();
        let peer = if self.peer.is_empty() {
            format!("{peer_role} reported no build identity")
        } else {
            format!("{peer_role} build is {:?}", self.peer)
        };
        format!(
            "{CONFIG_SYNC_BUILD_MISMATCH_PREFIX}: {local_role} build is {local:?} but {peer}. \
             CP and DP must run the same Ferrum Edge build; upgrade the CP and every DP together."
        )
    }
}

/// Require the peer's ConfigSync build identity to equal this build's.
///
/// There is no compatibility window: a different crate version, a different
/// [`CONFIG_SYNC_PROTOCOL_REVISION`], or a missing identity is refused.
pub fn check_config_sync_build_identity(peer_build: &str) -> Result<(), BuildIdentityMismatch> {
    if peer_build == config_sync_build_identity() {
        return Ok(());
    }
    Err(BuildIdentityMismatch {
        peer: peer_build.chars().take(MAX_PEER_BUILD_CHARS).collect(),
    })
}

/// Multi-CP reconnect backoff state. Backoff follows the failure sequence and
/// is not reset merely because the selected CP index changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCpBackoffState {
    pub backoff_secs: u64,
    pub current_cp_index: usize,
    pub full_cycle_count: u32,
}

impl MultiCpBackoffState {
    pub fn new() -> Self {
        Self {
            backoff_secs: BACKOFF_INITIAL_SECS,
            current_cp_index: 0,
            full_cycle_count: 0,
        }
    }
}

impl Default for MultiCpBackoffState {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of one ConfigSync stream attempt for backoff accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSyncAttemptOutcome {
    /// Transport/RPC failure before this attempt accepted any config.
    ConnectionError,
    /// The CP and DP run different builds: the CP refused Subscribe with its
    /// `FAILED_PRECONDITION` build-mismatch status, or a CP frame carried a
    /// build identity other than this DP's. Failover and accumulating backoff
    /// match [`Self::ConnectionError`], so a mixed rollout retries on the
    /// normal failure schedule instead of hot-looping. The mismatched CP is
    /// not an authoritative source for this DP.
    BuildMismatch,
    /// The CP answered the Subscribe RPC with `RESOURCE_EXHAUSTED`: a CP gRPC
    /// stream admission budget (total / per-namespace / per-principal /
    /// per-node / distinct-node) is saturated (issue #4531).
    ///
    /// Failover and backoff are identical to [`Self::ConnectionError`] — a
    /// refused DP must keep rotating and retrying — but the two are separate
    /// outcomes because a refusal is *proof the CP is alive and answering*,
    /// so the caller must not latch the DP's stale-config authority loss on it.
    AdmissionRefused,
    /// Transport/RPC failure after this attempt already accepted config.
    /// Counts as healthy progress for backoff reset while still reconnecting.
    ConnectionErrorAfterConfig,
    /// Stream ended cleanly after delivering at least one config message.
    CleanCloseAfterConfig,
    /// Stream accepted Subscribe then ended without a config message.
    CleanCloseWithoutConfig,
    /// Operator-driven disconnect (primary retry / TLS reload). Not a failure.
    IntentionalDisconnect,
    /// A cross-source FULL_SNAPSHOT was fenced as stale/unorderable, so the DP
    /// refused the stream before any delta from it could apply. Treated exactly
    /// like a connection failure for failover/backoff accounting: advance to the
    /// next CP and keep accumulating backoff. It must never reset backoff — a
    /// stale fallback CP is not healthy progress (issue #2970).
    StaleSnapshotFenced,
    /// The subscription never established a valid FULL_SNAPSHOT base (malformed,
    /// inconsistent, rejected, or a pre-snapshot DELTA). Fail over with
    /// accumulating backoff; never treat as delivered config.
    InvalidSubscriptionBase,
    /// A DELTA carried an envelope/body timestamp mismatch, an
    /// implausibly-future committed timestamp, or a stamp older than the
    /// applied authority watermark. Fail over with accumulating backoff so a
    /// skewed, hostile, or lagging CP cannot poison or roll back freshness.
    InvalidDeltaFreshness,
    /// An unusable FULL_SNAPSHOT arrived after a base was already accepted, or a
    /// non-empty DELTA was rejected. Keep serving last-known-good config, reset
    /// backoff, and reconnect to the same CP for a fresh authoritative snapshot
    /// (issues #2394 / mid-stream snapshot failure).
    ResyncAfterAcceptedConfig,
    /// The CP reported that its configuration source (database) is
    /// unavailable, so it is serving cached configuration, and another CP may
    /// still reach its source (issue #7639). Move to the next CP at once: the
    /// CP is alive, so this neither sleeps nor grows backoff, and
    /// [`CpSourceFailoverState`] bounds how many CPs one round visits.
    CpSourceUnavailable,
}

/// Advance multi-CP index/backoff after one attempt.
///
/// Returns whether the caller should sleep before the next attempt.
pub fn advance_multi_cp_backoff(
    state: &mut MultiCpBackoffState,
    cp_count: usize,
    outcome: ConfigSyncAttemptOutcome,
) -> bool {
    match outcome {
        ConfigSyncAttemptOutcome::IntentionalDisconnect => {
            state.backoff_secs = BACKOFF_INITIAL_SECS;
            false
        }
        ConfigSyncAttemptOutcome::CpSourceUnavailable => {
            if cp_count > 1 {
                state.current_cp_index = (state.current_cp_index + 1) % cp_count;
            }
            false
        }
        ConfigSyncAttemptOutcome::CleanCloseAfterConfig
        | ConfigSyncAttemptOutcome::ConnectionErrorAfterConfig
        | ConfigSyncAttemptOutcome::ResyncAfterAcceptedConfig => {
            // Healthy progress (or a resync after previously accepted config)
            // resets delay to the initial value before the next attempt.
            state.backoff_secs = BACKOFF_INITIAL_SECS;
            true
        }
        ConfigSyncAttemptOutcome::ConnectionError
        | ConfigSyncAttemptOutcome::BuildMismatch
        | ConfigSyncAttemptOutcome::AdmissionRefused
        | ConfigSyncAttemptOutcome::CleanCloseWithoutConfig
        | ConfigSyncAttemptOutcome::StaleSnapshotFenced
        | ConfigSyncAttemptOutcome::InvalidSubscriptionBase
        | ConfigSyncAttemptOutcome::InvalidDeltaFreshness => {
            if cp_count > 1 {
                let next_index = (state.current_cp_index + 1) % cp_count;
                if next_index == 0 {
                    state.full_cycle_count = state.full_cycle_count.saturating_add(1);
                }
                state.current_cp_index = next_index;
            }
            // Sleep with the current backoff, then grow for the next failure.
            // Callers sleep first, then invoke `grow_backoff_after_sleep`.
            true
        }
    }
}

/// Multi-CP preference for a CP whose configuration source is reachable
/// (issue #7639).
///
/// A CP that has lost its database keeps its ConfigSync streams up and serves
/// cached configuration by design, so a single-CP deployment keeps working.
/// With several CPs, a DP should instead be attached to one that can still read
/// the source, because only that one delivers revocations. This records which
/// CPs the DP has tried since its configuration last came from a CP with a
/// reachable source, whatever the attempt's outcome (an unreachable CP counts
/// as tried): the DP leaves a CP that reports an unavailable source while some
/// CP is still untried, and once every CP has been tried it stays where it is
/// (the stale-config bound still applies) and re-probes on
/// [`ConfigSyncStreamTimings::source_reprobe`]. Counting only CPs that
/// reported an unavailable source would make a DP whose other CPs are down
/// abandon the one usable CP forever.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpSourceFailoverState {
    /// Indexes of the CPs attempted in this round.
    tried: std::collections::BTreeSet<usize>,
    /// When the DP first stayed on a source-stale CP in this round. The
    /// re-probe is due a fixed interval after it, across reconnects, so a
    /// primary-retry timer shorter than the re-probe interval cannot keep
    /// postponing it.
    staying_since: Option<std::time::Instant>,
}

impl CpSourceFailoverState {
    pub fn new() -> Self {
        Self::default()
    }

    /// The DP is about to attempt the CP at `index`.
    pub fn note_attempt(&mut self, index: usize) {
        self.tried.insert(index);
    }

    /// Whether the DP should leave a CP that reports an unavailable source for
    /// the next configured CP. Never with a single CP, and not once every CP
    /// has been tried in this round.
    pub fn should_leave(&self, cp_count: usize) -> bool {
        cp_count > 1 && self.tried.len() < cp_count
    }

    /// A CP with a reachable source delivered usable configuration, or the
    /// re-probe interval elapsed: start a fresh round.
    pub fn reset(&mut self) {
        self.tried.clear();
        self.staying_since = None;
    }

    /// The DP stays on a source-stale CP: when to re-probe the others. The
    /// first stay of a round fixes the deadline at `now + after`.
    pub fn reprobe_deadline(
        &mut self,
        now: std::time::Instant,
        after: std::time::Duration,
    ) -> std::time::Instant {
        let since = *self.staying_since.get_or_insert(now);
        since.checked_add(after).unwrap_or(since)
    }

    /// CPs attempted in this round.
    pub fn tried_count(&self) -> usize {
        self.tried.len()
    }
}

/// Floor of the poll-stall threshold of [`CpConfigSourceFreshness`]: a CP
/// reports its source stale once no poll has completed for three poll
/// intervals, and never sooner than this.
pub const CONFIGSYNC_SOURCE_STALL_FLOOR_SECS: u64 = 60;

/// CP-side freshness of its own configuration source (issue #7639).
///
/// The CP keeps serving cached configuration when its database is unreachable.
/// It stamps every ConfigSync frame with how long ago it last loaded from the
/// source successfully, so a DP can bound how long it serves that
/// configuration and prefer a CP whose source is reachable.
///
/// `available` is the CP's shared `db_available` flag (the same atomic behind
/// `ferrum_database_config_source_connected`). The poll loop calls
/// [`Self::observe`] after every poll, which records the instant of the last
/// poll that left the source available. The source is reported stale when the
/// flag is down, when no poll has completed for the stall threshold (a poll
/// hung on a database that stopped answering leaves the flag up), and, for one
/// namespace, while that namespace's loads keep failing even though others
/// succeed ([`Self::record_namespace_load_failures`]). Stamps are monotonic
/// offsets from `epoch`, so a wall-clock step cannot move them.
#[derive(Debug)]
pub struct CpConfigSourceFreshness {
    epoch: std::time::Instant,
    available: std::sync::Arc<AtomicBool>,
    /// Offset in milliseconds from `epoch` of the last observation that found
    /// the source available. Starts at `0`: the CP reaches this point only
    /// after its initial load.
    last_available_ms: AtomicU64,
    /// No completed poll for longer than this reports the source stale even
    /// while `available` is still set.
    stall_after_ms: u64,
    /// Namespaces whose most recent load failed, each with the offset of the
    /// last observation before its failures began.
    namespace_failures: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl CpConfigSourceFreshness {
    /// `poll_interval` is the CP's `FERRUM_DB_POLL_INTERVAL`; the stall
    /// threshold is three of them, floored at
    /// [`CONFIGSYNC_SOURCE_STALL_FLOOR_SECS`].
    pub fn new(available: std::sync::Arc<AtomicBool>, poll_interval: std::time::Duration) -> Self {
        Self::new_at(std::time::Instant::now(), available, poll_interval)
    }

    /// [`Self::new`] with an explicit monotonic base (tests).
    pub fn new_at(
        epoch: std::time::Instant,
        available: std::sync::Arc<AtomicBool>,
        poll_interval: std::time::Duration,
    ) -> Self {
        let stall_after = poll_interval
            .saturating_mul(3)
            .max(std::time::Duration::from_secs(
                CONFIGSYNC_SOURCE_STALL_FLOOR_SECS,
            ));
        Self {
            epoch,
            available,
            last_available_ms: AtomicU64::new(0),
            stall_after_ms: u64::try_from(stall_after.as_millis()).unwrap_or(u64::MAX),
            namespace_failures: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn offset_ms(&self, now: std::time::Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX)
    }

    /// Record a completed poll: if the source is available now, it was last
    /// synced successfully at `now`.
    pub fn observe(&self) {
        self.observe_at(std::time::Instant::now());
    }

    /// [`Self::observe`] with an explicit instant (tests).
    pub fn observe_at(&self, now: std::time::Instant) {
        if self.available.load(Ordering::Relaxed) {
            self.last_available_ms
                .fetch_max(self.offset_ms(now), Ordering::Relaxed);
        }
    }

    /// Record which namespaces failed to load in a poll that covered every
    /// namespace the CP serves (an incremental poll or a full reload that
    /// otherwise succeeded). A namespace that keeps failing keeps the date its
    /// failures began; any namespace not listed loaded and is cleared.
    pub fn record_namespace_load_failures<'a>(&self, failed: impl IntoIterator<Item = &'a str>) {
        let since = self.last_available_ms.load(Ordering::Relaxed);
        let mut failures = self
            .namespace_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = std::collections::HashMap::new();
        for namespace in failed {
            let began = failures.get(namespace).copied().unwrap_or(since);
            next.insert(namespace.to_string(), began);
        }
        *failures = next;
    }

    /// Record a reload that covered only some namespaces and refreshed none:
    /// a full reload that ended in a validation rejection (issue #8059).
    /// `failed` namespaces are marked failing (one already failing keeps the
    /// date its failures began), `read` namespaces were read from a reachable
    /// source and are cleared, and every other namespace keeps its state,
    /// because the reload proves nothing about it.
    pub fn record_partial_namespace_load_outcome<'a>(
        &self,
        failed: impl IntoIterator<Item = &'a str>,
        read: impl IntoIterator<Item = &'a str>,
    ) {
        let since = self.last_available_ms.load(Ordering::Relaxed);
        let mut failures = self
            .namespace_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for namespace in read {
            failures.remove(namespace);
        }
        for namespace in failed {
            failures.entry(namespace.to_string()).or_insert(since);
        }
    }

    /// The `ConfigUpdate.config_source_stale_ms` value for a frame sent now to
    /// a DP of `namespace`: `0` while its configuration is current, otherwise
    /// the milliseconds since its last successful sync (at least `1`, so it
    /// never reads as available).
    pub fn stale_ms_for(&self, namespace: &str) -> u64 {
        self.stale_ms_for_at(namespace, std::time::Instant::now())
    }

    /// [`Self::stale_ms_for`] with an explicit instant (tests).
    pub fn stale_ms_for_at(&self, namespace: &str, now: std::time::Instant) -> u64 {
        let source = self.stale_ms_at(now);
        let namespace_failed_since = self
            .namespace_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(namespace)
            .copied();
        match namespace_failed_since {
            Some(since) => source.max(self.offset_ms(now).saturating_sub(since).max(1)),
            None => source,
        }
    }

    /// Source-wide staleness, ignoring per-namespace failures: `0` while the
    /// source is available and polls keep completing.
    pub fn stale_ms_at(&self, now: std::time::Instant) -> u64 {
        let elapsed = self
            .offset_ms(now)
            .saturating_sub(self.last_available_ms.load(Ordering::Relaxed));
        if self.available.load(Ordering::Relaxed) && elapsed <= self.stall_after_ms {
            return 0;
        }
        elapsed.max(1)
    }
}

/// Grow backoff after a failure sleep. No-op after successful/intentional paths
/// that already reset `backoff_secs`.
pub fn grow_backoff_after_failure_sleep(state: &mut MultiCpBackoffState) {
    state.backoff_secs = next_backoff_secs(state.backoff_secs, true);
}

/// A heartbeat frame is admissible only after this subscription has accepted
/// its authoritative FULL_SNAPSHOT base. Heartbeats are liveness-only and must
/// never establish that state.
pub fn heartbeat_frame_admissible(subscription_base_applied: bool) -> bool {
    subscription_base_applied
}

/// Map a transport/RPC failure onto the backoff outcome using whether this
/// attempt already accepted config (issue #2968).
pub fn connection_error_outcome(delivered_config: bool) -> ConfigSyncAttemptOutcome {
    if delivered_config {
        ConfigSyncAttemptOutcome::ConnectionErrorAfterConfig
    } else {
        ConfigSyncAttemptOutcome::ConnectionError
    }
}

/// The configured CP URLs that failed in the current failover round
/// (issue #7829).
///
/// A round starts when an attempt delivers config: the DP then held an
/// authoritative stream. The reconnect loop tries the configured CP URLs in
/// order, starting with the primary, and a URL fails in the round when an
/// attempt against it ends without delivering config: a failed
/// connect/subscribe, or a stream that ended (including a deliberate primary
/// retry or TLS rotation) before any config was accepted. An admission
/// refusal does not fail its URL: that CP is alive and only refused this DP
/// for capacity, which by design never latches the stale bound.
///
/// An attempt that ends without config is loss of authority only when the URL
/// the loop tries next (failures advance to the next configured URL) has
/// already failed in the round. Treating the first failure as loss latched the
/// configured stale bound (and failed closed) for a backoff interval on every
/// failover, primary retry and fallback stream rotation whenever the primary
/// was down, although a fallback was healthy. A total CP outage is still
/// detected, after at most one pass over the list. Keying on the next URL
/// rather than on "any URL untried" matters because a primary retry jumps back
/// to the first URL: with a dead primary and a fallback that connects but never
/// sends config, the loop cycles between those two and never reaches a third
/// URL, so an untried third URL must not keep authority alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpConnectFailureRound {
    failed: Vec<bool>,
}

impl CpConnectFailureRound {
    pub fn new(cp_count: usize) -> Self {
        Self {
            failed: vec![false; cp_count],
        }
    }

    /// Record an attempt against the URL at `cp_index` that ended without
    /// delivering config (a failed connect/subscribe, or a stream that closed
    /// or failed before any config) and return whether the DP keeps the
    /// authority it held: `true` while the URL the loop tries next has not
    /// failed in this round. Keeping authority maps to
    /// `record_cp_reconnecting`, which only moves a `Connected` DP; a DP that
    /// already lost authority, or never held it (cold start), stays `Lost`.
    pub fn connect_failed_retains_authority(&mut self, cp_index: usize) -> bool {
        self.mark_failed(cp_index);
        let cp_count = self.failed.len();
        if cp_count < 2 {
            return false;
        }
        let next_index = (cp_index + 1) % cp_count;
        self.failed.get(next_index).is_some_and(|failed| !failed)
    }

    /// Account for a finished attempt against the URL at `cp_index`. An
    /// attempt that delivered config starts a new round; any other outcome
    /// except an admission refusal fails that URL in the current round.
    pub fn finish_attempt(
        &mut self,
        cp_index: usize,
        delivered_config: bool,
        outcome: ConfigSyncAttemptOutcome,
    ) {
        if delivered_config {
            self.failed.fill(false);
        } else if outcome != ConfigSyncAttemptOutcome::AdmissionRefused {
            self.mark_failed(cp_index);
        }
    }

    fn mark_failed(&mut self, cp_index: usize) {
        if let Some(failed) = self.failed.get_mut(cp_index) {
            *failed = true;
        }
    }
}
