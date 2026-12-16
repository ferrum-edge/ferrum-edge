//! SNI-aware frontend certificate selection for Gateway-delivered TLS.
//!
//! A Kubernetes Gateway may terminate TLS for several hostnames from one data
//! plane: one listener may carry several `certificateRefs`, and several
//! Gateways in one namespace may each own their own certificate (issues #3267
//! and #3268). rustls selects a credential per ClientHello through a
//! [`rustls::server::ResolvesServerCert`], so that is where the choice belongs.
//!
//! Selection is exact-match first, then one-label wildcard, then the
//! deterministic fallback certificate. The index is built once per config
//! snapshot from data the control plane already authorized — no per-handshake
//! parsing, allocation, or locking, and no growth with request volume.
//!
//! Nothing here logs or formats key material: an entry is identified by its
//! `serving-namespace/serialized-owner/listener`, which is public Kubernetes
//! metadata.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{debug, info, warn};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;

use crate::fips::approved::Sha256;
use crate::tls::TlsPolicy;
use crate::tls::ocsp_recheck::{AcceptedStaple, StapleRetiringResolver, StapleTarget};
use crate::tls::source::{
    CertSource, MaterialError, MaterialKind, SourceScheme, load_material_blocking,
};

/// Emit a per-listener build event: WARN when a snapshot is staged, DEBUG
/// when a retry re-stages the snapshot already applied, so a listener that
/// stays withdrawn is not reported again on every retry.
macro_rules! build_warn {
    ($build:expr, $($arg:tt)+) => {
        match $build {
            GatewayCertificateBuild::Snapshot => warn!($($arg)+),
            GatewayCertificateBuild::Retry { .. } => debug!($($arg)+),
        }
    };
}

/// `build_warn!` for the build summary: INFO for a snapshot, DEBUG for a
/// retry.
macro_rules! build_info {
    ($build:expr, $($arg:tt)+) => {
        match $build {
            GatewayCertificateBuild::Snapshot => info!($($arg)+),
            GatewayCertificateBuild::Retry { .. } => debug!($($arg)+),
        }
    };
}

/// Upper bound on SNI names indexed across the whole snapshot.
///
/// The certificate set is already capped at admission
/// (`MAX_FRONTEND_TLS_CERTIFICATE_SOURCES`), but a single certificate may carry
/// an arbitrary number of SANs, so the derived index needs its own ceiling.
/// Every explicit listener hostname is indexed first. Only additional
/// certificate-derived SAN aliases beyond the bound are dropped with a warning,
/// so a SAN-heavy certificate can never displace another listener's declared
/// SNI mapping. An omitted catch-all alias falls through to the deterministic
/// fallback (and therefore to normal client certificate-name verification).
pub const MAX_SNI_INDEX_ENTRIES: usize = 4096;

/// One Gateway-owned certificate to install in the resolver.
#[derive(Debug, Clone)]
pub struct GatewayCertificateInput {
    pub cert_source: String,
    pub key_source: String,
    /// The owning listener's `hostname`, ASCII-lowercased. `None` is a
    /// catch-all listener: it contributes only the certificate's own SANs.
    pub hostname: Option<String>,
    /// `serving-namespace/serialized-owner/listener` — public metadata, used
    /// for diagnostics. Never contains certificate or key bytes.
    pub identity: String,
    /// Whether this certificate belongs to the snapshot's fallback listener.
    /// Runtime grouping by `identity` retains every RSA/ECDSA alternative on
    /// that listener even when only one serialized entry carries the marker.
    pub is_default: bool,
}

/// SNI → certificate index built once per config snapshot.
struct SniIndex {
    /// Listener hostnames are authoritative routing/ownership claims. Keep
    /// them separate from certificate-derived aliases so an unrelated
    /// certificate SAN can never become a signature-compatible fallback for a
    /// name another listener explicitly owns.
    declared_exact: HashMap<String, Vec<Arc<CertifiedKey>>>,
    declared_wildcard: HashMap<String, Vec<Arc<CertifiedKey>>>,
    /// Certificate-derived aliases are considered only when no listener
    /// hostname claims the SNI.
    san_exact: HashMap<String, Vec<Arc<CertifiedKey>>>,
    /// Keyed by the suffix AFTER `*.`, so `*.example.com` is stored as
    /// `example.com` and matched against a client name's parent domain.
    san_wildcard: HashMap<String, Vec<Arc<CertifiedKey>>>,
    fallback: Vec<Arc<CertifiedKey>>,
}

/// The SNI-selecting resolver a Gateway listener serves.
///
/// The index is held in an [`ArcSwap`] rather than inline so a stapled OCSP
/// response can be retired in place once it reaches its `nextUpdate` (issue
/// #4773): the published `Arc<ServerConfig>` is not replaceable without
/// `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED`, and the HTTP/3 listener rebuilds
/// its TLS 1.3-only config around this same resolver, so one atomic store is
/// what reaches HTTP/1.1, HTTP/2, HTTP/3 and TCP+TLS together. The handshake
/// path pays one `ArcSwap::load()` and nothing else — no lock, no allocation,
/// no per-request work.
///
/// `Debug` deliberately reports only counts: a `CertifiedKey` holds a live
/// signing key, and a resolver is reachable from broad runtime state dumps.
pub struct SniCertResolver {
    index: ArcSwap<SniIndex>,
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let index = self.index.load();
        f.debug_struct("SniCertResolver")
            .field(
                "exact_names",
                &(index.declared_exact.len() + index.san_exact.len()),
            )
            .field(
                "wildcard_names",
                &(index.declared_wildcard.len() + index.san_wildcard.len()),
            )
            .finish_non_exhaustive()
    }
}

impl SniIndex {
    /// The certificate candidates a server name selects, or `None` to use the
    /// fallback listener's candidates.
    ///
    /// Declared listener ownership beats every certificate-derived alias;
    /// within each tier exact beats wildcard. Wildcards match a single label,
    /// per RFC 6125 — `*.example.com` covers `a.example.com` but not
    /// `a.b.example.com` and not bare `example.com`.
    fn candidates(&self, server_name: &str) -> Option<&[Arc<CertifiedKey>]> {
        // Index keys are stored without the absolute-name trailing dot
        // (`normalize_indexable_sni_name`); look the client's name up the same
        // way, so `name.` can never bypass a claim — including a withdrawn
        // listener's empty one — and fall through to the fallback.
        let server_name = server_name.trim_end_matches('.');
        if let Some(certified_keys) = self.declared_exact.get(server_name) {
            return Some(certified_keys);
        }
        let wildcard_parent = server_name.split_once('.').and_then(|(label, parent)| {
            (!label.is_empty() && !parent.is_empty()).then_some(parent)
        });
        if let Some(parent) = wildcard_parent
            && let Some(certified_keys) = self.declared_wildcard.get(parent)
        {
            return Some(certified_keys);
        }
        if let Some(certified_keys) = self.san_exact.get(server_name) {
            return Some(certified_keys);
        }
        wildcard_parent.and_then(|parent| self.san_wildcard.get(parent).map(Vec::as_slice))
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // rustls already lowercases and validates the SNI host_name, and a
        // ClientHello without SNI (or with an unknown one) is answered with the
        // fallback rather than a handshake failure — the same credential a
        // single-certificate listener would have presented.
        let index = self.index.load();
        let signature_schemes = client_hello.signature_schemes();
        if let Some(candidates) = client_hello
            .server_name()
            .and_then(|server_name| index.candidates(server_name))
        {
            // A claimed exact/wildcard name is authoritative. If none of its
            // certificates supports the client's signature schemes, fail the
            // handshake rather than answering that name with an unrelated
            // fallback certificate.
            return select_compatible_certified_key(candidates, signature_schemes);
        }
        select_compatible_certified_key(&index.fallback, signature_schemes)
    }
}

impl StapleRetiringResolver for SniCertResolver {
    /// Publish a stapleless generation of the whole index.
    ///
    /// A staple is attached only when the snapshot serves exactly one
    /// certificate, but that one `Arc<CertifiedKey>` is reachable from several
    /// index entries (its listener hostname, each of its SANs, and the
    /// fallback). Rebuilding through one identity map keeps those entries
    /// pointing at the *same* replacement, so the candidate-set identity the
    /// index was built with survives the retirement.
    fn drop_stapled_ocsp_response(&self) -> bool {
        let current = self.index.load_full();
        let mut replacements: HashMap<usize, Arc<CertifiedKey>> = HashMap::new();
        for certified_key in current
            .declared_exact
            .values()
            .chain(current.declared_wildcard.values())
            .chain(current.san_exact.values())
            .chain(current.san_wildcard.values())
            .flatten()
            .chain(current.fallback.iter())
        {
            if certified_key.ocsp.is_none() {
                continue;
            }
            replacements
                .entry(Arc::as_ptr(certified_key) as usize)
                .or_insert_with(|| {
                    let mut without_staple = (**certified_key).clone();
                    without_staple.ocsp = None;
                    Arc::new(without_staple)
                });
        }
        if replacements.is_empty() {
            return false;
        }
        self.index.store(Arc::new(SniIndex {
            declared_exact: retire_index(&current.declared_exact, &replacements),
            declared_wildcard: retire_index(&current.declared_wildcard, &replacements),
            san_exact: retire_index(&current.san_exact, &replacements),
            san_wildcard: retire_index(&current.san_wildcard, &replacements),
            fallback: retire_candidates(&current.fallback, &replacements),
        }));
        true
    }
}

/// One index map with every stapled credential swapped for its replacement.
fn retire_index(
    names: &HashMap<String, Vec<Arc<CertifiedKey>>>,
    replacements: &HashMap<usize, Arc<CertifiedKey>>,
) -> HashMap<String, Vec<Arc<CertifiedKey>>> {
    names
        .iter()
        .map(|(name, candidates)| (name.clone(), retire_candidates(candidates, replacements)))
        .collect()
}

/// One candidate list with every stapled credential swapped for its
/// replacement, preserving order and the identity relationship between entries.
fn retire_candidates(
    candidates: &[Arc<CertifiedKey>],
    replacements: &HashMap<usize, Arc<CertifiedKey>>,
) -> Vec<Arc<CertifiedKey>> {
    candidates
        .iter()
        .map(|candidate| {
            replacements
                .get(&(Arc::as_ptr(candidate) as usize))
                .cloned()
                .unwrap_or_else(|| candidate.clone())
        })
        .collect()
}

/// First certificate whose signing key can satisfy the ClientHello. One
/// listener may legitimately carry RSA and ECDSA certificateRefs for the same
/// SNI; retaining only the first would make the other credential unreachable.
fn select_compatible_certified_key(
    candidates: &[Arc<CertifiedKey>],
    signature_schemes: &[rustls::SignatureScheme],
) -> Option<Arc<CertifiedKey>> {
    candidates
        .iter()
        .find(|candidate| candidate.key.choose_scheme(signature_schemes).is_some())
        .cloned()
}

/// Build the frontend `ServerConfig` that serves a Gateway's whole certificate
/// set, selecting per ClientHello by SNI.
///
/// Fails closed PER LISTENER: a certificate that cannot be read, parsed,
/// paired, or is expired withdraws its whole listener identity (every
/// certificate of that listener), and every other listener keeps serving. The
/// withdrawn listener's declared hostname stays claimed with no candidate, so a
/// handshake for it is refused rather than answered with another listener's
/// certificate, and a withdrawn fallback listener leaves unmatched / no-SNI
/// handshakes refused. One listener's unloadable certificate (for example a
/// Secret this data plane cannot read) must not refuse the whole snapshot,
/// so the other listeners keep receiving configuration. A malformed or
/// conflicting listener hostname claim still refuses the whole set, since it is
/// a control-plane contract violation, not a per-listener load failure. A
/// configured stapled OCSP response is attached only while exactly one
/// certificate is served; one that cannot be read or does not belong to that
/// certificate leaves it served unstapled, and one authenticated for it that
/// reports it revoked withdraws its listener. Neither refuses the set.
///
/// This entry point has no previously accepted set, so nothing is retained;
/// see [`load_gateway_multi_cert_tls_config_with_handshake_scope`].
pub fn load_gateway_multi_cert_tls_config(
    certificates: &[GatewayCertificateInput],
    client_ca_bundle_path: Option<&str>,
    ocsp_response_source: Option<&str>,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<rustls::ServerConfig>, anyhow::Error> {
    load_gateway_multi_cert_tls_config_with_handshake_scope(
        certificates,
        client_ca_bundle_path,
        ocsp_response_source,
        tls_policy,
        cert_expiry_warning_days,
        revocation_expiry_warning_days,
        crls,
        None,
        &AcceptedGatewayCertificates::default(),
        GatewayCertificateBuild::Snapshot,
    )
    .map(|loaded| loaded.config)
}

/// Certificates the last accepted Gateway resolver served, keyed by the exact
/// listener identity and certificate/key source references they were loaded
/// from.
///
/// The data plane re-reads every listener's material on each snapshot. When a
/// re-read fails for a reference that pins its content by digest (the
/// control plane's `k8s://<ns>/<secret>#tls.crt?sha256=…` form) and that exact
/// reference was served by the previous accepted resolver, the certificate
/// already in memory is the same content the control plane still asks for,
/// so it keeps serving instead of withdrawing the listener over a transient
/// read failure. Nothing here can outlive the control plane's intent: an entry
/// is used only for a reference the CURRENT snapshot carries unchanged, a
/// changed digest or a removed listener never matches, and each accepted
/// build replaces the whole set with exactly what it served.
///
/// Held only between snapshot builds, never consulted on the handshake path.
/// Keys hold only public listener metadata and source references; `Debug`
/// reports a count, never key material.
///
/// It also records the listeners that build withdrew for a reason only a new
/// snapshot can change (material that was read but is invalid, expired or
/// does not pair, or a staple reporting the certificate revoked). A retry of
/// the same snapshot ([`GatewayCertificateBuild::Retry`]) keeps those withdrawn
/// without reading them again; a snapshot build ignores the record.
#[derive(Clone, Default)]
pub struct AcceptedGatewayCertificates {
    entries: HashMap<RetentionKey, ServedCertificate>,
    withdrawn_until_snapshot: HashSet<String>,
    /// The listeners that build withdrew because a read failed or was not
    /// attempted. A retry reads them last, in a rotating order.
    withdrawn_retryable: HashSet<String>,
}

impl std::fmt::Debug for AcceptedGatewayCertificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedGatewayCertificates")
            .field("certificates", &self.entries.len())
            .field(
                "withdrawn_until_snapshot",
                &self.withdrawn_until_snapshot.len(),
            )
            .field("withdrawn_retryable", &self.withdrawn_retryable.len())
            .finish_non_exhaustive()
    }
}

impl AcceptedGatewayCertificates {
    /// Number of retainable certificates the accepted resolver served.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many listeners the build that produced this set withdrew: those
    /// only a new snapshot can change, then those a retry reads again.
    #[cfg(test)]
    pub(crate) fn withdrawn_listener_counts(&self) -> (usize, usize) {
        (
            self.withdrawn_until_snapshot.len(),
            self.withdrawn_retryable.len(),
        )
    }

    /// Build the set a previous accepted build would hold after serving the
    /// certificate parsed from PEM for `input`. As in a real build, it is
    /// recorded only when the material matches the digest `input` pins
    /// (`material_matches_pinned_digest`); otherwise the set is empty. No
    /// expiry check is run, so a test can stand in a certificate that has
    /// since expired.
    #[doc(hidden)]
    pub fn with_certificate_for_tests(
        input: &GatewayCertificateInput,
        cert_pem: &[u8],
        key_pem: &[u8],
        tls_policy: &TlsPolicy,
    ) -> Result<Self, anyhow::Error> {
        let cert_chain = crate::tls::parse_pem_certificate_bundle(cert_pem, "test cert", "test")?;
        let leaf = cert_chain
            .first()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("test certificate chain is empty"))?;
        let key = crate::tls::parse_pem_private_key(key_pem, "test key", "test")?;
        let certified_key =
            CertifiedKey::from_der(cert_chain, key, tls_policy.crypto_provider.as_ref())
                .map_err(|error| anyhow::anyhow!("test certificate pair: {error}"))?;
        let mut entries = HashMap::new();
        if material_matches_pinned_digest(input, cert_pem, key_pem) {
            entries.insert(
                RetentionKey::of(input),
                ServedCertificate {
                    certified_key: Arc::new(certified_key),
                    leaf,
                    cert_source_id: "test".to_string(),
                    key_source_id: "test".to_string(),
                    retainable: true,
                },
            );
        }
        Ok(Self {
            entries,
            withdrawn_until_snapshot: HashSet::new(),
            withdrawn_retryable: HashSet::new(),
        })
    }
}

/// `(listener identity, cert source, key source)` exactly as delivered.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RetentionKey {
    identity: String,
    cert_source: String,
    key_source: String,
}

impl RetentionKey {
    fn of(input: &GatewayCertificateInput) -> Self {
        Self {
            identity: input.identity.clone(),
            cert_source: input.cert_source.clone(),
            key_source: input.key_source.clone(),
        }
    }
}

/// The content digest both of a certificate's source references pin, when
/// they are the control plane's digest-pinned Kubernetes Secret form
/// (`k8s://<ns>/<secret>#tls.crt?sha256=…` with the same digest on the key).
///
/// Only that form can be retained across a failed re-read: the digest names
/// the Secret's TLS material, and the loaded material is checked against it
/// (see [`tls_secret_material_digest_of_material`]). A file path or a
/// secret-manager reference names a location whose content can change, or be
/// removed on purpose, without the reference changing, so a failed re-read of
/// one never keeps the old certificate serving.
fn pinned_reference_digest(input: &GatewayCertificateInput) -> Option<String> {
    fn digest(source: &str, kind: MaterialKind) -> Option<String> {
        match CertSource::parse(source, kind) {
            CertSource::Uri(uri) if uri.scheme == SourceScheme::K8sSecret => uri
                .options
                .get("sha256")
                .filter(|digest| !digest.is_empty())
                .cloned(),
            _ => None,
        }
    }
    let cert = digest(&input.cert_source, MaterialKind::Cert)?;
    let key = digest(&input.key_source, MaterialKind::Key)?;
    (cert == key).then_some(cert)
}

/// Whether material read for `input` may be retained across a later failed
/// re-read: both references pin the same digest and the material is exactly
/// what that digest names. Material read after the Secret was rotated, but
/// before the control plane published the new digest, does not match.
fn material_matches_pinned_digest(
    input: &GatewayCertificateInput,
    cert: &[u8],
    key: &[u8],
) -> bool {
    pinned_reference_digest(input)
        .is_some_and(|expected| tls_secret_material_digest_of_material(cert, key) == expected)
}

/// Whether loading `input` reads a remote source (the Kubernetes API or a
/// secret manager), which can stall for the whole per-source timeout.
fn reads_remote_source(input: &GatewayCertificateInput) -> bool {
    [
        (input.cert_source.as_str(), MaterialKind::Cert),
        (input.key_source.as_str(), MaterialKind::Key),
    ]
    .into_iter()
    .any(|(source, kind)| {
        matches!(
            CertSource::parse(source, kind),
            CertSource::Uri(uri)
                if uri.scheme == SourceScheme::K8sSecret || uri.scheme.is_secret_provider()
        )
    })
}

/// The digest the control plane pins a Gateway `kubernetes.io/tls` Secret
/// reference with: SHA-256 over the Secret's `tls.crt` and `tls.key` data as
/// the Kubernetes API serves them (standard base64), separated by one zero
/// byte. The control plane's translation and the data plane's check below
/// both use this one definition.
pub(crate) fn tls_secret_material_digest(encoded_cert: &str, encoded_key: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(encoded_cert.as_bytes());
    digest.update([0u8]);
    digest.update(encoded_key.as_bytes());
    hex::encode(digest.finalize())
}

/// The control plane's Secret material digest (`tls_secret_material_digest`)
/// of the decoded bytes a data plane reads. The API serves Secret `data` as
/// canonical standard base64, so encoding the bytes again reproduces what the
/// control plane digested.
pub fn tls_secret_material_digest_of_material(cert: &[u8], key: &[u8]) -> String {
    let engine = base64::engine::general_purpose::STANDARD;
    let encoded_key = zeroize::Zeroizing::new(engine.encode(key));
    tls_secret_material_digest(&engine.encode(cert), &encoded_key)
}

/// The result of building a Gateway's SNI resolver.
pub struct GatewayMultiCertTlsConfig {
    pub config: Arc<rustls::ServerConfig>,
    /// What this build served, to pass as `previous` to the next build once
    /// this one is accepted.
    pub accepted: AcceptedGatewayCertificates,
    /// Listener identities withdrawn because a certificate could not be
    /// served.
    pub withdrawn_listeners: usize,
    /// Which listeners were withdrawn, and which of them only because a read
    /// failed or was not attempted.
    pub withdrawn: WithdrawnListeners,
    /// Certificates that could not be re-read and kept serving the previously
    /// accepted material for an unchanged, digest-pinned reference.
    pub retained_certificates: usize,
    /// A retry build's stapled OCSP response, enrolled for retirement only
    /// once its resolver is committed ([`PendingStapleEnrollment::enroll`]).
    /// A snapshot build enrolls its staple itself, so this is `None` then.
    pub pending_staple: Option<PendingStapleEnrollment>,
}

/// A stapled OCSP response a retry build accepted for the resolver it built.
///
/// Enrolling it marks the staple of the resolver serving now as superseded,
/// so it is enrolled only when the retry's resolver is committed; a retry
/// that is discarded drops it unenrolled.
pub struct PendingStapleEnrollment {
    staple: AcceptedStaple,
    resolver: Arc<crate::tls::acme::AcmeTlsAlpnResolver>,
}

impl std::fmt::Debug for PendingStapleEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingStapleEnrollment")
            .finish_non_exhaustive()
    }
}

impl PendingStapleEnrollment {
    /// Hand the staple to the periodic re-check, for the resolver it was
    /// accepted for.
    pub fn enroll(self) {
        self.staple.enroll(&self.resolver);
    }
}

impl std::fmt::Debug for GatewayMultiCertTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayMultiCertTlsConfig")
            .field("accepted", &self.accepted)
            .field("withdrawn_listeners", &self.withdrawn_listeners)
            .field(
                "retryable_withdrawn_listeners",
                &self.withdrawn.retryable.len(),
            )
            .field("retained_certificates", &self.retained_certificates)
            .finish_non_exhaustive()
    }
}

/// The listener identities a build withdrew.
///
/// Identities are public listener metadata
/// (`serving-namespace/serialized-owner/listener`), never key material.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WithdrawnListeners {
    /// Every withdrawn listener.
    pub all: BTreeSet<String>,
    /// The withdrawn listeners whose certificate could not be read, or whose
    /// read was not attempted because failed reads had spent the build's
    /// budget. Re-staging the same snapshot may cure them once the source
    /// answers again. A listener withdrawn over material that was read but is
    /// invalid, expired or does not pair, or over a staple reporting its
    /// certificate revoked, is not here: only a new snapshot can change that.
    pub retryable: BTreeSet<String>,
}

/// Why a Gateway certificate set is being built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayCertificateBuild {
    /// A control-plane snapshot is being staged.
    Snapshot,
    /// The snapshot already applied is being staged again because some of its
    /// listeners were withdrawn over a failed or skipped read. A certificate
    /// the previous build served for an unchanged, digest-pinned reference is
    /// reused without reading it again (after its validity is checked), so a
    /// retry reads only what is not serving. A listener the previous build
    /// withdrew for a reason only a new snapshot can change stays withdrawn
    /// without a read. Per-listener outcomes the snapshot build already
    /// reported are logged at DEBUG.
    ///
    /// A retry's reads are bounded as a whole: every read, successful or not,
    /// counts against the build's read budget, so one retry holds the
    /// ConfigSync loop for at most that budget plus one certificate.
    Retry {
        /// How many retries of this snapshot ran before this one. The
        /// listeners withdrawn over a failed or skipped read are read last,
        /// starting at a different one each round, so listeners whose reads
        /// stall cannot spend the budget before the same readable listener on
        /// every retry. Served certificates are selected in the delivered
        /// order whatever the read order.
        round: usize,
    },
}

/// [`load_gateway_multi_cert_tls_config`] that binds
/// [`crate::tls::client_trust::bind_live_handshake_verifier`] for `handshake_scope`
/// and may keep serving certificates from `previous`, the set the last
/// accepted build served (see [`AcceptedGatewayCertificates`]). `build` says
/// whether a snapshot is staged or the applied one is retried (see
/// [`GatewayCertificateBuild`]).
///
/// CP-delivered Gateway snapshots must pass
/// [`crate::tls::ClientTrustScope::ProxyFrontend`]: the resulting `ServerConfig`
/// keeps this resolver (the CP server certificate) while handshake-time
/// client-certificate verification reads the live operator verifier and
/// CertificateRequest CA-name hints stay generation-neutral. Without the
/// wrapper, an accepted additive CA/CRL reload would keep rejecting new
/// H1/H2/TCP handshakes against the snapshot's stale inner verifier (issue
/// #3857).
#[allow(clippy::too_many_arguments)]
pub fn load_gateway_multi_cert_tls_config_with_handshake_scope(
    certificates: &[GatewayCertificateInput],
    client_ca_bundle_path: Option<&str>,
    ocsp_response_source: Option<&str>,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    handshake_scope: Option<crate::tls::ClientTrustScope>,
    previous: &AcceptedGatewayCertificates,
    build: GatewayCertificateBuild,
) -> Result<GatewayMultiCertTlsConfig, anyhow::Error> {
    if certificates.is_empty() {
        anyhow::bail!("Gateway frontend TLS was requested with no certificate sources");
    }
    if certificates.len() > crate::config::types::MAX_FRONTEND_TLS_CERTIFICATE_SOURCES {
        anyhow::bail!(
            "Gateway frontend TLS certificate set exceeds {} sources",
            crate::config::types::MAX_FRONTEND_TLS_CERTIFICATE_SOURCES
        );
    }
    validate_explicit_listener_claims(certificates)?;

    // Load every certificate, recording the listener identities with any
    // certificate that cannot be served. A listener is withdrawn as a whole
    // (never partially), matching how translation withdraws a listener whose
    // certificateRefs cannot all be resolved. A certificate whose re-read
    // fails keeps the material the previous accepted build served for the
    // same digest-pinned reference, after its validity is checked again.
    let mut withdrawn: HashSet<&str> = HashSet::new();
    // Listeners withdrawn only because a read failed or was not attempted:
    // re-staging this snapshot later may cure them.
    let mut retryable: HashSet<&str> = HashSet::new();
    let mut retained_certificates = 0usize;
    // Reads continue past a failure now, so an unresponsive Kubernetes API or
    // secret manager would otherwise cost one full per-source timeout for
    // every certificate in the set. Once failed reads have spent the same
    // whole-build budget a background TLS build gets, the remaining remote
    // reads of this build are not attempted: they count as failed (and may
    // still be retained below), and the next snapshot tries them again.
    // Without a usable executor no remote read can run at all (each fails
    // fast on its own), so there is no budget to enforce.
    // A retry counts every read against the budget, not only failed ones
    // (see `GatewayCertificateBuild::Retry`).
    let read_budget = crate::tls::source::effective_tls_source_executor()
        .ok()
        .map(|executor| executor.background_build_deadline());
    let mut budgeted_read_time = Duration::ZERO;
    // Listeners a retry has started reading. Their remaining certificateRefs
    // are read even once the budget is spent: a listener is served only
    // whole, so stopping part way would discard the reads it already made,
    // and a listener whose refs together outlast the budget would never be
    // restored. This bounds a retry by the budget plus one listener's reads
    // (two where the rotation splits a listener's refs).
    let mut started_listeners: HashSet<&str> = HashSet::new();
    let read_order = certificate_read_order(certificates, previous, build);
    // Loaded certificates with their delivered position, so the served set is
    // assembled in delivered order whatever order they were read in.
    let mut loaded_at: Vec<(usize, &GatewayCertificateInput, ServedCertificate)> =
        Vec::with_capacity(certificates.len());
    for position in read_order {
        let input = &certificates[position];
        // Another certificateRef of this listener already failed and the
        // listener is withdrawn as a whole: reading the rest would only spend
        // the failed-read budget other listeners may need.
        if withdrawn.contains(input.identity.as_str()) {
            continue;
        }
        // A retry keeps a listener the applied build withdrew for a reason
        // only a new snapshot can change (it was reported then): reading it
        // again could serve a certificate a staple reported revoked, or
        // material the control plane has not published.
        if matches!(build, GatewayCertificateBuild::Retry { .. })
            && previous
                .withdrawn_until_snapshot
                .contains(input.identity.as_str())
        {
            withdrawn.insert(input.identity.as_str());
            continue;
        }
        // A retry stages the snapshot that is already applied. A certificate
        // its committed resolver serves for this unchanged, digest-pinned
        // reference is that same content, so it is reused without another
        // read: a retry then reads only the listeners that are not serving,
        // instead of every Secret of the set on each attempt. Its validity is
        // checked again (without repeating the near-expiry warning); an
        // expired one is read like any other.
        if matches!(build, GatewayCertificateBuild::Retry { .. })
            && let Some(certificate) = previously_served(previous, input)
            && crate::tls::check_cert_chain_expiry(
                &certificate.certified_key.cert,
                "Gateway server TLS cert",
                &certificate.cert_source_id,
                0,
            )
            .is_ok()
        {
            loaded_at.push((position, input, certificate.clone()));
            continue;
        }
        let started = Instant::now();
        let budget_spent = read_budget.is_some_and(|budget| budgeted_read_time >= budget)
            && !(matches!(build, GatewayCertificateBuild::Retry { .. })
                && started_listeners.contains(input.identity.as_str()));
        started_listeners.insert(input.identity.as_str());
        let loaded = if budget_spent && reads_remote_source(input) {
            Err(LoadFailure {
                error: anyhow::anyhow!(
                    "not read: failed certificate reads in this snapshot already used the \
                     build's source budget"
                ),
                read_failed: true,
            })
        } else {
            load_certified_key(input, tls_policy, cert_expiry_warning_days)
        };
        let LoadFailure { error, read_failed } = match loaded {
            Ok(certificate) => {
                if matches!(build, GatewayCertificateBuild::Retry { .. }) {
                    budgeted_read_time += started.elapsed();
                }
                loaded_at.push((position, input, certificate));
                continue;
            }
            Err(failure) => {
                budgeted_read_time += started.elapsed();
                failure
            }
        };
        match previously_served(previous, input).map(|certificate| {
            crate::tls::check_cert_chain_expiry(
                &certificate.certified_key.cert,
                "Gateway server TLS cert",
                &certificate.cert_source_id,
                cert_expiry_warning_days,
            )
            .map(|()| certificate.clone())
        }) {
            Some(Ok(certificate)) => {
                build_warn!(
                    build,
                    certificate = %crate::startup::sanitize_startup_cause(&input.identity, &[]),
                    error = %crate::startup::sanitize_startup_cause(&error, &[]),
                    "Gateway frontend TLS listener certificate could not be re-read; its source \
                     reference is unchanged, so the certificate this data plane already accepted \
                     for it keeps serving"
                );
                retained_certificates += 1;
                loaded_at.push((position, input, certificate));
            }
            Some(Err(validity_error)) => {
                build_warn!(
                    build,
                    certificate = %crate::startup::sanitize_startup_cause(&input.identity, &[]),
                    error = %crate::startup::sanitize_startup_cause(&error, &[]),
                    validity = %crate::startup::sanitize_startup_cause(&validity_error, &[]),
                    effect = withdrawal_effect(input),
                    "Gateway frontend TLS listener certificate could not be re-read and the \
                     certificate previously accepted for it is no longer valid; this listener is \
                     withdrawn and every other listener keeps serving"
                );
                // Not retryable: the unchanged digest-pinned reference names
                // exactly the content that has expired, so a successful read
                // would return it again. Only a new snapshot (a renewed
                // certificate, so a new digest) changes it.
                withdrawn.insert(input.identity.as_str());
            }
            None => {
                build_warn!(
                    build,
                    certificate = %crate::startup::sanitize_startup_cause(&input.identity, &[]),
                    error = %crate::startup::sanitize_startup_cause(&error, &[]),
                    effect = withdrawal_effect(input),
                    "Gateway frontend TLS listener certificate could not be loaded; this listener \
                     is withdrawn and every other listener keeps serving"
                );
                withdrawn.insert(input.identity.as_str());
                if read_failed {
                    retryable.insert(input.identity.as_str());
                }
            }
        }
    }
    loaded_at.sort_unstable_by_key(|(position, _, _)| *position);
    let survivors: Vec<(&GatewayCertificateInput, ServedCertificate)> = loaded_at
        .into_iter()
        .filter(|(_, input, _)| !withdrawn.contains(input.identity.as_str()))
        .map(|(_, input, certificate)| (input, certificate))
        .collect();

    // What this build serves, unstapled, for the next build to fall back on.
    let mut accepted = AcceptedGatewayCertificates::default();
    for (input, certificate) in &survivors {
        if certificate.retainable {
            accepted
                .entries
                .insert(RetentionKey::of(input), certificate.clone());
        }
    }

    // A single stapled OCSP response is bound to ONE certificate, so it is
    // only correct to attach while exactly one certificate is SERVED — decided
    // from the certificates that actually loaded, not from the delivered set,
    // so a withdrawal never leaves the survivor needlessly unstapled. With
    // several, it is deliberately not attached to any: stapling a response for
    // the wrong certificate breaks handshakes with clients that check staple
    // validity, and guessing which certificate it belongs to is not something
    // the operator asked for.
    if ocsp_response_source.is_some() && survivors.len() > 1 {
        build_warn!(
            build,
            certificate_count = survivors.len(),
            "A stapled OCSP response is configured but this data plane serves several Gateway \
             certificates; the response is bound to one certificate and is not stapled to any \
             of them"
        );
    }
    let single_survivor = survivors.len() == 1;

    let mut cert_display = String::new();
    let mut key_display = String::new();
    let mut loaded = Vec::with_capacity(survivors.len());
    let mut accepted_staple: Option<AcceptedStaple> = None;
    for (input, certificate) in survivors {
        let ServedCertificate {
            certified_key,
            leaf,
            cert_source_id,
            key_source_id,
            retainable: _,
        } = certificate;
        let certified_key = match ocsp_response_source {
            Some(source) if single_survivor => match staple_certificate(
                source,
                input,
                &certified_key,
                revocation_expiry_warning_days,
            ) {
                Ok((stapled, staple)) => {
                    accepted_staple = Some(staple);
                    stapled
                }
                // An authenticated response says this certificate is revoked:
                // it must not be served at all, stapled or not. Withdraw its
                // listener like any other certificate that cannot be served.
                // Not retryable: only a new snapshot can change that.
                Err(StapleFailure {
                    error,
                    certificate_revoked: true,
                }) => {
                    build_warn!(
                        build,
                        certificate = %crate::startup::sanitize_startup_cause(&input.identity, &[]),
                        error = %crate::startup::sanitize_startup_cause(&error, &[]),
                        effect = withdrawal_effect(input),
                        "The configured stapled OCSP response reports the one Gateway certificate \
                         served as revoked; this listener is withdrawn"
                    );
                    withdrawn.insert(input.identity.as_str());
                    accepted
                        .entries
                        .retain(|key, _| key.identity != input.identity);
                    continue;
                }
                // The staple cannot be read, or does not belong to this
                // certificate (after withdrawals it may belong to one that is
                // no longer served). Serve the certificate unstapled, exactly
                // as a multi-certificate set is served: these certificates are
                // delivered by the control plane, so refusing the snapshot
                // here would let one operator-side staple problem, or one
                // listener's unloadable certificate, freeze every listener's
                // configuration again.
                Err(StapleFailure { error, .. }) => {
                    build_warn!(
                        build,
                        certificate = %crate::startup::sanitize_startup_cause(&input.identity, &[]),
                        error = %crate::startup::sanitize_startup_cause(&error, &[]),
                        "The configured stapled OCSP response could not be attached to the one \
                         Gateway certificate served; it is served without a staple"
                    );
                    certified_key
                }
            },
            _ => certified_key,
        };

        if cert_display.is_empty() {
            cert_display = cert_source_id;
            key_display = key_source_id;
        }
        loaded.push((input, certified_key, leaf));
    }
    if cert_display.is_empty() {
        cert_display = "no loadable Gateway certificate".to_string();
        key_display = cert_display.clone();
    }

    let mut declared_exact: HashMap<String, Vec<Arc<CertifiedKey>>> = HashMap::new();
    let mut declared_wildcard: HashMap<String, Vec<Arc<CertifiedKey>>> = HashMap::new();
    let mut san_exact: HashMap<String, Vec<Arc<CertifiedKey>>> = HashMap::new();
    let mut san_wildcard: HashMap<String, Vec<Arc<CertifiedKey>>> = HashMap::new();
    let mut indexed_names = 0usize;
    let mut dropped_names = 0usize;

    // Declared listener hostnames are the operator's routing contract and must
    // never lose an index slot to certificate-derived SANs. Index every one in
    // a first pass; the admitted certificate set is capped at 256, so these
    // always fit under the separate 4096-name ceiling. If this public loader is
    // called with a larger hand-built set, fail the snapshot closed rather than
    // answering a declared hostname with the fallback certificate.
    // A withdrawn listener keeps its declared hostname claimed with NO
    // candidate: the resolver then refuses that name's handshake instead of
    // answering it with the fallback (another listener's) certificate.
    // Hostnames were validated, and kept unique per listener identity, by
    // `validate_explicit_listener_claims` above.
    for input in certificates
        .iter()
        .filter(|input| withdrawn.contains(input.identity.as_str()))
    {
        let Some(hostname) = input
            .hostname
            .as_deref()
            .and_then(normalize_indexable_sni_name)
        else {
            continue;
        };
        let wildcard_parent = hostname
            .strip_prefix("*.")
            .filter(|parent| !parent.is_empty())
            .map(str::to_string);
        let (map, key) = match wildcard_parent {
            Some(parent) => (&mut declared_wildcard, parent),
            None => (&mut declared_exact, hostname),
        };
        if let Entry::Vacant(entry) = map.entry(key) {
            if indexed_names >= MAX_SNI_INDEX_ENTRIES {
                anyhow::bail!(
                    "Gateway frontend TLS explicit listener hostname index exceeds {} entries",
                    MAX_SNI_INDEX_ENTRIES
                );
            }
            entry.insert(Vec::new());
            indexed_names += 1;
        }
    }

    for (input, certified_key, _) in &loaded {
        let Some(raw_hostname) = input.hostname.as_deref() else {
            continue;
        };
        let hostname = normalize_indexable_sni_name(raw_hostname).ok_or_else(|| {
            anyhow::anyhow!(
                "Gateway certificate {} has an invalid explicit listener hostname",
                input.identity
            )
        })?;
        if !index_sni_name(
            &mut declared_exact,
            &mut declared_wildcard,
            hostname,
            certified_key,
            &input.identity,
            &mut indexed_names,
        ) {
            anyhow::bail!(
                "Gateway frontend TLS explicit listener hostname index exceeds {} entries",
                MAX_SNI_INDEX_ENTRIES
            );
        }
    }

    // Certificate SANs are useful aliases, especially for catch-all listeners,
    // but they are subordinate to declared listener hostnames. Once the bound
    // is reached, omit only additional SAN aliases; no later listener can lose
    // its explicit SNI mapping because those mappings were installed above.
    for (input, certified_key, leaf) in &loaded {
        for name in leaf_dns_sans(leaf)
            .into_iter()
            .filter_map(|name| normalize_indexable_sni_name(&name))
        {
            if !index_sni_name(
                &mut san_exact,
                &mut san_wildcard,
                name,
                certified_key,
                &input.identity,
                &mut indexed_names,
            ) {
                dropped_names += 1;
            }
        }
    }

    if dropped_names > 0 {
        build_warn!(
            build,
            dropped_names,
            limit = MAX_SNI_INDEX_ENTRIES,
            "Gateway frontend TLS SNI index reached its limit; additional certificate SAN aliases \
             were omitted after every declared listener hostname was indexed"
        );
    }

    // The fallback is listener-scoped, not certificate-scoped. If the selected
    // catch-all/default listener carries RSA + ECDSA refs, retain both so an
    // unmatched/no-SNI ClientHello can negotiate a compatible signing key.
    // A snapshot with no marker (older CP / hand-written config) uses the first
    // listener identity in deterministic input order.
    let fallback_identity = certificates
        .iter()
        .find(|input| input.is_default)
        .or_else(|| certificates.first())
        .map(|input| input.identity.as_str())
        .ok_or_else(|| {
            anyhow::anyhow!("Gateway frontend TLS produced no fallback listener identity")
        })?;
    let fallback: Vec<Arc<CertifiedKey>> = loaded
        .iter()
        .filter(|(input, _, _)| input.identity == fallback_identity)
        .map(|(_, certified_key, _)| certified_key.clone())
        .collect();
    // A withdrawn fallback listener leaves unmatched / no-SNI handshakes
    // refused: answering them with an unrelated listener's certificate is a
    // name mismatch the operator never configured.
    if fallback.is_empty() {
        build_warn!(
            build,
            "Gateway frontend TLS fallback listener has no loadable certificate; handshakes \
             without a matching SNI name are refused"
        );
    }

    build_info!(
        build,
        certificate_count = certificates.len(),
        withdrawn_listeners = withdrawn.len(),
        retryable_withdrawn_listeners = retryable.len(),
        retained_certificates,
        declared_exact_names = declared_exact.len(),
        declared_wildcard_names = declared_wildcard.len(),
        san_exact_names = san_exact.len(),
        san_wildcard_names = san_wildcard.len(),
        "Built SNI-aware Gateway frontend TLS certificate resolver"
    );

    let sni_resolver = Arc::new(SniCertResolver {
        index: ArcSwap::new(Arc::new(SniIndex {
            declared_exact,
            declared_wildcard,
            san_exact,
            san_wildcard,
            fallback,
        })),
    });
    // ACME TLS-ALPN-01 validation still wins over SNI selection, exactly as it
    // does on a single-certificate listener.
    let resolver = Arc::new(crate::tls::acme::AcmeTlsAlpnResolver::with_resolver(
        sni_resolver,
    ));
    // Issue #4773: hand the exact resolver this snapshot installs to the
    // periodic re-check, which retires the staple once it reaches
    // `nextUpdate`. Without this the Gateway frontend validated a staple,
    // recorded its deadline, and then served it forever — the single
    // certificate path has been enrolled since issue #4505 item 4.
    // A retry build may be discarded, and enrolling marks the staple of the
    // resolver that is serving as superseded, so a retry hands its staple
    // over to be enrolled only when its resolver is committed.
    let mut pending_staple = None;
    if let Some(accepted_staple) = accepted_staple {
        match build {
            GatewayCertificateBuild::Snapshot => accepted_staple.enroll(&resolver),
            GatewayCertificateBuild::Retry { .. } => {
                pending_staple = Some(PendingStapleEnrollment {
                    staple: accepted_staple,
                    resolver: Arc::clone(&resolver),
                });
            }
        }
    }
    let client_ca_source =
        client_ca_bundle_path.map(|source| CertSource::parse(source, MaterialKind::CaBundle));

    let config = crate::tls::finish_frontend_server_config(
        resolver,
        client_ca_source.as_ref(),
        false,
        tls_policy,
        cert_expiry_warning_days,
        crls,
        &cert_display,
        &key_display,
        handshake_scope,
    )?;
    // A retry of this snapshot keeps these withdrawn without reading them,
    // and reads the retryable ones last.
    accepted.withdrawn_until_snapshot = withdrawn
        .iter()
        .filter(|identity| !retryable.contains(*identity))
        .map(|identity| (*identity).to_string())
        .collect();
    accepted.withdrawn_retryable = retryable
        .iter()
        .map(|identity| (*identity).to_string())
        .collect();
    let withdrawn_identities = WithdrawnListeners {
        all: withdrawn
            .iter()
            .map(|identity| (*identity).to_string())
            .collect(),
        retryable: retryable
            .iter()
            .map(|identity| (*identity).to_string())
            .collect(),
    };
    Ok(GatewayMultiCertTlsConfig {
        config,
        accepted,
        withdrawn_listeners: withdrawn.len(),
        withdrawn: withdrawn_identities,
        retained_certificates,
        pending_staple,
    })
}

/// The order a build reads `certificates` in, as delivered positions.
///
/// A snapshot reads in delivered order. A retry reads every listener the
/// applied build did not withdraw over a failed read first (served pinned
/// certificates are reused without a read, and listeners it keeps withdrawn
/// are skipped), then the listeners withdrawn over a failed or skipped read,
/// starting at a different one each round.
fn certificate_read_order(
    certificates: &[GatewayCertificateInput],
    previous: &AcceptedGatewayCertificates,
    build: GatewayCertificateBuild,
) -> Vec<usize> {
    let GatewayCertificateBuild::Retry { round } = build else {
        return (0..certificates.len()).collect();
    };
    let (mut order, retried): (Vec<usize>, Vec<usize>) =
        (0..certificates.len()).partition(|position| {
            !previous
                .withdrawn_retryable
                .contains(certificates[*position].identity.as_str())
        });
    if !retried.is_empty() {
        let start = round % retried.len();
        order.extend(retried[start..].iter().chain(&retried[..start]).copied());
    }
    order
}

/// What a withdrawn listener's handshakes now do, for its warning.
fn withdrawal_effect(input: &GatewayCertificateInput) -> &'static str {
    if input.hostname.is_some() {
        "its declared hostname refuses TLS handshakes"
    } else {
        "it declares no hostname: names only its certificate covered now get the fallback \
         listener's certificate, or are refused if this was the fallback listener, as are \
         handshakes without a matching SNI name"
    }
}

/// The certificate the previous accepted build served for `input`, when
/// `input`'s references are digest-pinned and unchanged (see
/// [`AcceptedGatewayCertificates`]).
fn previously_served<'a>(
    previous: &'a AcceptedGatewayCertificates,
    input: &GatewayCertificateInput,
) -> Option<&'a ServedCertificate> {
    pinned_reference_digest(input).and_then(|_| previous.entries.get(&RetentionKey::of(input)))
}

/// Revalidate listener ownership on the data plane before loading key material.
///
/// Kubernetes translation already withdraws an explicit-hostname collision,
/// but ConfigSync is still a hostile serialization boundary. A buggy or
/// compromised control plane must not be able to bypass that decision and make
/// the resolver combine two listeners' different certificate sets as signing
/// candidates for one claimed name. One listener identity must also carry one
/// consistent hostname across all of its certificateRefs.
fn validate_explicit_listener_claims(
    certificates: &[GatewayCertificateInput],
) -> Result<(), anyhow::Error> {
    let mut listener_hostnames: HashMap<&str, Option<String>> = HashMap::new();
    let mut listener_certificates: HashMap<(String, &str), Vec<(String, String)>> = HashMap::new();

    for input in certificates {
        let hostname = input
            .hostname
            .as_deref()
            .map(|hostname| {
                normalize_indexable_sni_name(hostname).ok_or_else(|| {
                    anyhow::anyhow!(
                        "Gateway certificate entry has an invalid explicit listener hostname"
                    )
                })
            })
            .transpose()?;
        match listener_hostnames.entry(input.identity.as_str()) {
            Entry::Occupied(entry) if entry.get() != &hostname => {
                anyhow::bail!(
                    "Gateway frontend TLS listener identity carries inconsistent hostname claims"
                );
            }
            Entry::Occupied(_) => {}
            Entry::Vacant(entry) => {
                entry.insert(hostname.clone());
            }
        }
        if let Some(hostname) = hostname {
            listener_certificates
                .entry((hostname, input.identity.as_str()))
                .or_default()
                .push((input.cert_source.clone(), input.key_source.clone()));
        }
    }

    let mut hostname_certificates: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for ((hostname, _identity), certificate_set) in listener_certificates {
        match hostname_certificates.entry(hostname) {
            Entry::Occupied(entry) if entry.get() != &certificate_set => {
                anyhow::bail!(
                    "Gateway frontend TLS snapshot contains conflicting certificate sets for one explicit listener hostname"
                );
            }
            Entry::Occupied(_) => {}
            Entry::Vacant(entry) => {
                entry.insert(certificate_set);
            }
        }
    }
    Ok(())
}

/// One certificate ready to serve: loaded now, or kept from the previous
/// accepted build. Never stapled — a staple is attached only after the set of
/// served certificates is known.
#[derive(Clone)]
struct ServedCertificate {
    certified_key: Arc<CertifiedKey>,
    leaf: CertificateDer<'static>,
    cert_source_id: String,
    key_source_id: String,
    /// The references are digest-pinned and the material that was read
    /// matches that digest, so a later failed re-read of the same references
    /// may keep serving it. A read that raced a Secret rotation (the content
    /// no longer matches the digest the control plane sent) is served this
    /// time but never retained.
    retainable: bool,
}

/// Load the configured stapled OCSP response, bind it to the one certificate
/// being served, and return that certificate carrying it plus the acceptance
/// that must be enrolled with the resolver serving it.
///
/// Issue #4300: the staple is bound to this exact leaf/issuer before it can be
/// served. Acceptance goes through the shared `crate::tls::ocsp_recheck`
/// helper, which is also the only way a staple becomes trackable — that is
/// what keeps a certificate source from being added without enrolment (issue
/// #4773, refs #4792).
fn staple_certificate(
    source: &str,
    input: &GatewayCertificateInput,
    certified_key: &Arc<CertifiedKey>,
    revocation_expiry_warning_days: u64,
) -> Result<(Arc<CertifiedKey>, AcceptedStaple), StapleFailure> {
    let not_revoked = |error: anyhow::Error| StapleFailure {
        error,
        certificate_revoked: false,
    };
    let cert_source = CertSource::parse(source, MaterialKind::Ocsp);
    let material = load_material_blocking(&cert_source, MaterialKind::Ocsp).map_err(|error| {
        not_revoked(crate::tls::material_load_error(
            "server TLS OCSP response",
            error,
        ))
    })?;
    let bytes = material.bytes.expose_secret().to_vec();
    // Bounded structural admission first; the certificate-bound half runs
    // against the chain that will serve the response.
    let structure = crate::tls::ocsp::validate_structure(&bytes).map_err(|error| {
        not_revoked(anyhow::anyhow!(
            "OCSP response source {:?} was rejected: {error}",
            material.display_source_id
        ))
    })?;
    debug!(
        ocsp_source = %material.display_source_id,
        ocsp_der_bytes = structure.der_len,
        ocsp_single_responses = structure.single_responses,
        "Admitted the structure of a stapled OCSP response; certificate binding is checked \
         against the served leaf and issuer before it is attached"
    );
    let accepted_staple = match crate::tls::ocsp_recheck::accept_stapled_response(
        &bytes,
        &certified_key.cert,
        StapleTarget::GatewayCertificate(input.identity.as_str()),
        cert_source.source_id(),
        material.display_source_id.clone(),
        revocation_expiry_warning_days,
    ) {
        Ok(accepted_staple) => accepted_staple,
        Err(error) => {
            return Err(StapleFailure {
                error,
                certificate_revoked: crate::tls::ocsp::reports_authenticated_revocation(
                    &bytes,
                    &certified_key.cert,
                ),
            });
        }
    };
    let mut stapled = CertifiedKey::clone(certified_key);
    stapled.ocsp = Some(bytes);
    Ok((Arc::new(stapled), accepted_staple))
}

/// Why the configured OCSP response was not stapled to a certificate.
struct StapleFailure {
    error: anyhow::Error,
    /// The response is authenticated for this certificate and reports it
    /// revoked: the certificate itself must not be served.
    certificate_revoked: bool,
}

/// Why one certificate could not be loaded.
struct LoadFailure {
    error: anyhow::Error,
    /// Reading the material failed (or was not attempted), so a later attempt
    /// may succeed. Material that was read but is invalid, expired or does not
    /// pair is not retryable: only a new snapshot can change it.
    read_failed: bool,
}

impl From<anyhow::Error> for LoadFailure {
    fn from(error: anyhow::Error) -> Self {
        Self {
            error,
            read_failed: false,
        }
    }
}

impl LoadFailure {
    fn read(label: &str, error: MaterialError) -> Self {
        Self {
            read_failed: read_may_succeed_later(&error),
            error: crate::tls::material_load_error(label, error),
        }
    }
}

/// Whether a failed material read may succeed if it is simply tried again:
/// an I/O error, a provider or Kubernetes API error (including one the API
/// answered, such as a Secret this data plane may not read yet), a timeout,
/// or an unavailable executor. A malformed reference, an unsupported scheme,
/// a selector that contradicts the field, or oversized material is fixed only
/// by a new snapshot.
fn read_may_succeed_later(error: &MaterialError) -> bool {
    matches!(
        error,
        MaterialError::Io { .. }
            | MaterialError::Secret { .. }
            | MaterialError::DeadlineExceeded
            | MaterialError::ExecutorUnavailable
    )
}

/// Load and pair one certificate, returning it plus its parsed leaf DER.
fn load_certified_key(
    input: &GatewayCertificateInput,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
) -> Result<ServedCertificate, LoadFailure> {
    let cert_source = CertSource::parse(input.cert_source.as_str(), MaterialKind::Cert);
    let key_source = CertSource::parse(input.key_source.as_str(), MaterialKind::Key);
    if matches!(&key_source, CertSource::Uri(uri) if uri.scheme == SourceScheme::Pkcs11) {
        return Err(anyhow::anyhow!(
            "Gateway certificate {} uses a PKCS#11 key source, which the multi-certificate \
             frontend does not support",
            input.identity
        )
        .into());
    }

    let cert_material = load_material_blocking(&cert_source, MaterialKind::Cert)
        .map_err(|error| LoadFailure::read("Gateway server TLS cert", error))?;
    crate::tls::check_cert_expiry_from_pem_bytes(
        cert_material.bytes.expose_secret(),
        "Gateway server TLS cert",
        &cert_material.display_source_id,
        cert_expiry_warning_days,
    )
    .map_err(|error| LoadFailure {
        error,
        // A certificate that is not valid YET (a renewal whose `notBefore`
        // is just ahead of this clock) becomes servable without any change,
        // so a retry may cure it; an expired one never does.
        read_failed: chain_not_yet_valid(cert_material.bytes.expose_secret()),
    })?;
    let cert_chain = crate::tls::parse_pem_certificate_bundle(
        cert_material.bytes.expose_secret(),
        "Gateway server TLS cert",
        &cert_material.display_source_id,
    )?;
    let leaf = cert_chain.first().cloned().ok_or_else(|| {
        anyhow::anyhow!("Gateway certificate {} has an empty chain", input.identity)
    })?;

    let key_material = load_material_blocking(&key_source, MaterialKind::Key)
        .map_err(|error| LoadFailure::read("Gateway server TLS private key", error))?;
    let key = crate::tls::parse_pem_private_key(
        key_material.bytes.expose_secret(),
        "Gateway server TLS private key",
        &key_material.display_source_id,
    )?;

    let certified_key =
        CertifiedKey::from_der(cert_chain, key, tls_policy.crypto_provider.as_ref()).map_err(
            |error| {
                anyhow::anyhow!(
                    "Gateway certificate {} cert and key do not form a valid pair: {error}",
                    input.identity
                )
            },
        )?;
    let retainable = material_matches_pinned_digest(
        input,
        cert_material.bytes.expose_secret(),
        key_material.bytes.expose_secret(),
    );

    Ok(ServedCertificate {
        certified_key: Arc::new(certified_key),
        leaf,
        cert_source_id: cert_material.display_source_id,
        key_source_id: key_material.display_source_id,
        retainable,
    })
}

/// Whether any certificate in a PEM chain has a `notBefore` still in the
/// future. Unparsable material is not "not yet valid".
fn chain_not_yet_valid(pem: &[u8]) -> bool {
    let Ok(chain) = crate::tls::parse_pem_certificate_bundle(pem, "Gateway server TLS cert", "")
    else {
        return false;
    };
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    chain.iter().any(|der| {
        X509Certificate::from_der(der.as_ref())
            .is_ok_and(|(_, certificate)| certificate.validity().not_before.timestamp() > now)
    })
}

/// Add one normalized name without allowing derived aliases to grow the index
/// past its fixed bound. Returns `false` only when this would be a new entry at
/// capacity; duplicate names append bounded signature-compatible candidates in
/// deterministic input order.
fn index_sni_name(
    exact: &mut HashMap<String, Vec<Arc<CertifiedKey>>>,
    wildcard: &mut HashMap<String, Vec<Arc<CertifiedKey>>>,
    name: String,
    certified_key: &Arc<CertifiedKey>,
    identity: &str,
    indexed_names: &mut usize,
) -> bool {
    let wildcard_parent = name
        .strip_prefix("*.")
        .filter(|parent| !parent.is_empty())
        .map(str::to_string);
    let (map, key) = match wildcard_parent {
        Some(parent) => (wildcard, parent),
        None => (exact, name),
    };
    match map.entry(key) {
        std::collections::hash_map::Entry::Occupied(entry) => {
            if !entry
                .get()
                .iter()
                .any(|existing| Arc::ptr_eq(existing, certified_key))
            {
                debug!(
                    server_name = %entry.key(),
                    certificate = identity,
                    "Gateway certificate added as another signature-compatible candidate for this SNI name"
                );
                entry.into_mut().push(certified_key.clone());
            }
            true
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            if *indexed_names >= MAX_SNI_INDEX_ENTRIES {
                return false;
            }
            entry.insert(vec![certified_key.clone()]);
            *indexed_names += 1;
            true
        }
    }
}

/// Canonicalize a listener hostname or certificate SAN for rustls lookup.
/// Gateway translation already emits this shape, but the runtime also accepts
/// native/ConfigSync snapshots and therefore defends the boundary itself.
fn normalize_indexable_sni_name(name: &str) -> Option<String> {
    let normalized = name.trim_end_matches('.').to_ascii_lowercase();
    is_indexable_sni_name(&normalized).then_some(normalized)
}

/// DNS SANs of a leaf certificate, ASCII-lowercased.
///
/// A certificate that cannot be parsed here is not an error: it already passed
/// `CertifiedKey::from_der`, so it is usable — it simply contributes no
/// SAN-derived names and stays reachable by listener hostname or fallback.
fn leaf_dns_sans(leaf: &CertificateDer<'_>) -> Vec<String> {
    let Ok((_, certificate)) = X509Certificate::from_der(leaf.as_ref()) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for extension in certificate.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
            for general_name in &san.general_names {
                if let GeneralName::DNSName(value) = general_name {
                    names.push(value.to_ascii_lowercase());
                }
            }
        }
    }
    names
}

/// Whether a name is safe to put in the SNI index.
///
/// Rejects the bare `*` catch-all (that is the fallback slot's job, not a
/// wildcard entry), empty labels, over-long names, and anything outside the
/// LDH + `*.` shape a ClientHello `server_name` can carry — a name rustls would
/// never present cannot be matched and would only take up index space.
fn is_indexable_sni_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name == "*" {
        return false;
    }
    let candidate = name.strip_prefix("*.").unwrap_or(name);
    if candidate.is_empty() {
        return false;
    }
    candidate.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_certified_key(
        algorithm: &'static rcgen::SignatureAlgorithm,
        dns_name: &str,
    ) -> Arc<CertifiedKey> {
        let key_pair = rcgen::KeyPair::generate_for(algorithm).expect("test key pair");
        let params = rcgen::CertificateParams::new(vec![dns_name.to_string()])
            .expect("test certificate parameters");
        let certificate = params.self_signed(&key_pair).expect("test certificate");
        let private_key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der())
            .expect("test private key DER");
        let provider = rustls::crypto::ring::default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(private_key)
            .expect("test signing key");
        Arc::new(CertifiedKey::new(
            vec![certificate.der().clone()],
            signing_key,
        ))
    }

    #[test]
    fn indexable_sni_names_reject_unusable_shapes() {
        assert!(is_indexable_sni_name("api.example.com"));
        assert!(is_indexable_sni_name("*.example.com"));
        assert!(!is_indexable_sni_name("*"));
        assert!(!is_indexable_sni_name(""));
        assert!(!is_indexable_sni_name("a..b"));
        assert!(!is_indexable_sni_name("a_b.example.com"));
        assert!(!is_indexable_sni_name("-api.example.com"));
        assert!(!is_indexable_sni_name("api-.example.com"));
        assert!(!is_indexable_sni_name(&"a".repeat(254)));
    }

    #[test]
    fn one_sni_keeps_and_selects_signature_compatible_certificate_candidates() {
        let ecdsa = test_certified_key(&rcgen::PKCS_ECDSA_P256_SHA256, "api.example.com");
        let ed25519 = test_certified_key(&rcgen::PKCS_ED25519, "api.example.com");
        let mut exact = HashMap::new();
        let mut wildcard = HashMap::new();
        let mut indexed_names = 0;
        assert!(index_sni_name(
            &mut exact,
            &mut wildcard,
            "api.example.com".to_string(),
            &ecdsa,
            "ferrum/edge/https",
            &mut indexed_names,
        ));
        assert!(index_sni_name(
            &mut exact,
            &mut wildcard,
            "api.example.com".to_string(),
            &ed25519,
            "ferrum/edge/https",
            &mut indexed_names,
        ));

        let candidates = exact.get("api.example.com").expect("SNI candidates");
        assert_eq!(indexed_names, 1, "the bound counts names, not algorithms");
        assert_eq!(candidates.len(), 2);
        let selected =
            select_compatible_certified_key(candidates, &[rustls::SignatureScheme::ED25519])
                .expect("Ed25519 candidate");
        assert!(Arc::ptr_eq(&selected, &ed25519));
        assert!(
            select_compatible_certified_key(
                candidates,
                &[rustls::SignatureScheme::RSA_PKCS1_SHA256],
            )
            .is_none(),
            "an SNI with no compatible key must fail instead of falling back"
        );
    }

    #[test]
    fn an_absolute_server_name_selects_the_same_claim_as_the_relative_one() {
        let declared = test_certified_key(&rcgen::PKCS_ECDSA_P256_SHA256, "claimed.example.com");
        let index = SniIndex {
            declared_exact: HashMap::from([
                ("claimed.example.com".to_string(), vec![declared.clone()]),
                // A withdrawn listener's claim: present, with no candidate.
                ("withdrawn.example.com".to_string(), Vec::new()),
            ]),
            declared_wildcard: HashMap::from([("withdrawn.example.net".to_string(), Vec::new())]),
            san_exact: HashMap::new(),
            san_wildcard: HashMap::new(),
            fallback: vec![declared.clone()],
        };

        let claimed = index
            .candidates("claimed.example.com.")
            .expect("an absolute name selects its declared claim");
        assert!(Arc::ptr_eq(&claimed[0], &declared));
        for withdrawn in ["withdrawn.example.com.", "api.withdrawn.example.net."] {
            assert_eq!(
                index.candidates(withdrawn).map(<[_]>::len),
                Some(0),
                "{withdrawn} must hit the withdrawn claim, never the fallback"
            );
        }
    }

    #[test]
    fn declared_listener_names_cannot_fall_through_to_unrelated_san_candidates() {
        let declared = test_certified_key(&rcgen::PKCS_ECDSA_P256_SHA256, "claimed.example.com");
        let san_alias = test_certified_key(&rcgen::PKCS_ED25519, "alias.example.com");
        let index = SniIndex {
            declared_exact: HashMap::from([(
                "claimed.example.com".to_string(),
                vec![declared.clone()],
            )]),
            declared_wildcard: HashMap::from([("example.net".to_string(), vec![declared.clone()])]),
            san_exact: HashMap::from([
                ("claimed.example.com".to_string(), vec![san_alias.clone()]),
                ("api.example.net".to_string(), vec![san_alias.clone()]),
                ("unclaimed.example.org".to_string(), vec![san_alias.clone()]),
            ]),
            san_wildcard: HashMap::new(),
            fallback: vec![san_alias.clone()],
        };

        let exact_claim = index
            .candidates("claimed.example.com")
            .expect("declared exact candidates");
        assert_eq!(exact_claim.len(), 1);
        assert!(Arc::ptr_eq(&exact_claim[0], &declared));

        let wildcard_claim = index
            .candidates("api.example.net")
            .expect("declared wildcard candidates");
        assert_eq!(wildcard_claim.len(), 1);
        assert!(Arc::ptr_eq(&wildcard_claim[0], &declared));

        let unclaimed_alias = index
            .candidates("unclaimed.example.org")
            .expect("unclaimed SAN alias candidates");
        assert_eq!(unclaimed_alias.len(), 1);
        assert!(Arc::ptr_eq(&unclaimed_alias[0], &san_alias));
    }
}
