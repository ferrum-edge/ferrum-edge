//! TLS/mTLS configuration for all gateway surfaces (frontend, backend, admin, gRPC).
//!
//! **CA trust chain resolution** (all 8 backend protocol paths follow this):
//! 1. Proxy-specific CA (`backend_tls_server_ca_cert_path`) → sole trust anchor
//! 2. Global CA bundle (`FERRUM_TLS_CA_BUNDLE_PATH`) → sole trust anchor
//! 3. Neither set → bundled webpki roots (secure default)
//! 4. Explicit opt-out → `backend_tls_verify_server_cert: false` skips verification
//!
//! **CA exclusivity**: When a custom CA is configured, it is the **sole** trust
//! anchor — the bundled webpki roots are NOT added. This prevents internal backends
//! from being MITMed via any public CA.
//!
//! **TLS policy**: Optional hardening via `FERRUM_TLS_CIPHER_SUITES`,
//! `FERRUM_TLS_MIN_VERSION`, and `FERRUM_TLS_KEY_EXCHANGE_GROUPS`. Applied to
//! both inbound listeners and outbound backend connections.

pub mod acme;
#[cfg(test)]
mod acme_final_publication_tests;
#[cfg(test)]
mod acme_renewal_resume_tests;
pub mod backend;
pub mod client_trust;
pub mod crl_policy;
pub mod events;
pub mod frontend_reload;
pub mod inventory;
pub mod inventory_cache;
// Renewal-lease coordination is consumed by the `acme`-feature renewal
// scheduler and by external tests; the default (no-`acme`) build compiles it
// unused, so suppress dead-code warnings for the whole module.
#[allow(dead_code)]
pub mod lease;
pub mod managed;
pub mod multi_cert;
pub mod ocsp;
pub mod ocsp_recheck;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub(crate) mod private_file;
pub mod san;
pub mod shared_store;
#[cfg(test)]
mod shared_store_tests;
pub mod source;
#[allow(dead_code)]
pub mod spiffe;
#[cfg(test)]
mod store_atomicity_tests;
pub(crate) mod store_dir;

pub use client_trust::{
    ClientTrustAdmission, ClientTrustMaterial, ClientTrustScope, ClientTrustSession,
    ClientTrustSessionGuard, TrustFencedStream,
};
pub use frontend_reload::{
    AcceptedFrontendTls, FrontendTlsRebuildFn, FrontendTlsRebuilt, FrontendTlsReloadConfig,
    SharedAcceptedFrontendTls, SharedFrontendTls, accepted_frontend_tls_slot_with,
    empty_accepted_frontend_tls_slot, empty_frontend_tls_slot, frontend_tls_slot_with,
    spawn_frontend_tls_reload_task,
};

#[allow(unused_imports)]
pub use spiffe::{
    InboundAdmissionArtifact, SharedBundleSlot, SharedInboundAdmissionArtifact,
    SpiffeClientCertResolver, SpiffeServerCertResolver, SpiffeTlsError,
    build_spiffe_client_cert_verifier, build_spiffe_client_cert_verifier_for_inbound_admission,
    build_spiffe_inbound_config, build_spiffe_outbound_config, inbound_admission_artifact,
    shared_bundle_slot,
};

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tracing::{info, warn};
use x509_parser::prelude::*;

use rustls::pki_types::CertificateRevocationListDer;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::EnvConfig;
use crate::tls::source::{
    CertSource, CertSourceUri, MaterialKind, SourceScheme, load_material_blocking,
};

/// Loaded CRL data shared across all TLS surfaces. Empty when no CRL file is configured.
pub type CrlList = Arc<Vec<CertificateRevocationListDer<'static>>>;
pub type SharedCrlList = Arc<arc_swap::ArcSwap<Vec<CertificateRevocationListDer<'static>>>>;

pub fn shared_crl_list(crls: CrlList) -> SharedCrlList {
    Arc::new(arc_swap::ArcSwap::new(crls))
}

/// Fixed operator-facing PEM parse failure class. Never interpolate
/// PEM parser or I/O diagnostics: they can echo malformed PEM lines or bytes.
const PEM_CERTIFICATE_PARSE_FAILURE_CLASS: &str = "malformed PEM certificate record";

/// Fixed operator-facing trust-anchor admission failure class. Never interpolate
/// the rejected certificate DER or rustls admission diagnostics.
const PEM_TRUST_ROOT_ADMISSION_FAILURE_CLASS: &str = "certificate failed trust-anchor admission";

/// Bound certificate/key parsing work for file and provider-backed material.
///
/// Inline PEM has a tighter 1 MiB configuration limit, but file/provider
/// sources reach this shared parser directly. Rejecting oversized material
/// before decoding prevents hostile sources from driving unbounded PEM work.
/// Kept equal to [`crate::config::env_config::HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES`]
/// so the source ceiling and parse admission cannot drift.
pub(crate) const MAX_PEM_MATERIAL_BYTES: usize =
    crate::config::env_config::HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES;

/// A bundle this large is already far beyond a practical TLS chain or trust
/// store. Keep record enumeration bounded independently of the byte ceiling.
pub(crate) const MAX_PEM_CERTIFICATE_RECORDS: usize = 4096;

/// Keep known schema/surface labels actionable without trusting arbitrary
/// context passed through public certificate-validation helpers. In particular,
/// a composed label may include a document key or a source reference.
fn material_diagnostic_label(label: &str) -> String {
    match label {
        "backend_tls_client_cert_path"
        | "backend_tls_client_key_path"
        | "backend_tls_server_ca_cert_path"
        | "mesh_route_dispatch.backend_tls.client_cert_path"
        | "mesh_route_dispatch.backend_tls.client_key_path"
        | "mesh_route_dispatch.backend_tls.server_ca_cert_path"
        | "FERRUM_BACKEND_TLS_CLIENT_CERT_PATH"
        | "FERRUM_BACKEND_TLS_CLIENT_KEY_PATH"
        | "FERRUM_TLS_CA_BUNDLE_PATH"
        | "FERRUM_TLS_CRL_FILE_PATH"
        | "cert_pem"
        | "ca_bundle_pem"
        | "acme_renewal_cert"
        | "ACME order finalization"
        | "server TLS cert"
        | "server TLS private key"
        | "server TLS OCSP response"
        | "client CA bundle"
        | "backend CA bundle"
        | "backend TLS client certificate"
        | "backend TLS client private key"
        | "Gateway server TLS cert"
        | "Gateway server TLS private key"
        | "mesh server TLS cert"
        | "mesh server TLS private key"
        | "mesh client CA bundle"
        | "gateway SVID certificate chain"
        | "gateway SVID trust bundle"
        | "gateway SVID key"
        | "SPIFFE trust bundle"
        | "Workload API local trust bundle"
        | "Workload API federated trust bundle"
        | "DTLS certificate"
        | "DTLS private key"
        | "DTLS CA bundle"
        | "DTLS frontend cert"
        | "DTLS client CA cert"
        | "DP gRPC TLS CA cert"
        | "DP gRPC TLS client cert"
        | "Mesh gRPC TLS CA cert"
        | "Mesh gRPC TLS client cert"
        | "gRPC health probe CA"
        | "gRPC health probe client cert"
        | "gRPC health probe client key"
        | "Health check CA"
        | "Health check client cert"
        | "Health check client key" => format!("`{label}`"),
        _ => format!("{label:?}"),
    }
}

fn material_load_error(label: &str, error: source::MaterialError) -> anyhow::Error {
    // Keep the typed failure class, never the provider/I/O payload or its chain.
    anyhow::anyhow!(
        "{}: failed to read TLS material or resolve its source ({})",
        material_diagnostic_label(label),
        error.failure_class()
    )
}

/// Parse a non-empty PEM certificate bundle without silently dropping records.
///
/// Display sources can contain filesystem paths; quote them for withholding.
/// Certificate record indexes are one-based and refer to the original order in
/// the configured bundle.
pub(crate) fn parse_pem_certificate_bundle(
    pem_data: &[u8],
    label: &str,
    display_source: &str,
) -> Result<Vec<CertificateDer<'static>>, anyhow::Error> {
    let label = material_diagnostic_label(label);
    if pem_data.len() > MAX_PEM_MATERIAL_BYTES {
        return Err(anyhow::anyhow!(
            "{}: certificate bundle in {:?} exceeds the {} byte admission limit",
            label,
            display_source,
            MAX_PEM_MATERIAL_BYTES
        ));
    }

    let certificates = CertificateDer::pem_slice_iter(pem_data)
        .enumerate()
        .map(|(index, result)| {
            if index >= MAX_PEM_CERTIFICATE_RECORDS {
                return Err(anyhow::anyhow!(
                    "{}: certificate bundle in {:?} exceeds the {} record admission limit",
                    label,
                    display_source,
                    MAX_PEM_CERTIFICATE_RECORDS
                ));
            }
            result.map_err(|_error| {
                anyhow::anyhow!(
                    "{}: certificate record #{} in {:?} is malformed: {}",
                    label,
                    index + 1,
                    display_source,
                    PEM_CERTIFICATE_PARSE_FAILURE_CLASS
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    if certificates.is_empty() {
        return Err(anyhow::anyhow!(
            "{}: no valid PEM certificates (no CERTIFICATE records) found in {:?}",
            label,
            display_source
        ));
    }

    // Approved key strengths and forms, when FIPS mode is enforced.
    //
    // This is the single PEM certificate-loading boundary for frontend, admin,
    // backend, mesh, DTLS, CP/DP, health-check, SPIFFE, and client-CA material,
    // which is exactly why the check belongs here rather than at a dozen
    // construction sites. It is a load/reload path, never the request path.
    //
    // Every record in the bundle is checked, including intermediates and trust
    // anchors: an approved leaf chained to an RSA-1024 issuer is still an
    // RSA-1024 signature verification. The record index is reported so a
    // multi-record bundle names the offending entry, and the diagnostic itself
    // carries no path, subject, or key bytes — `display_source` is deliberately
    // not interpolated into it.
    // The policy helper bounds its label by truncation, so pass a fixed label
    // there and keep the complete, safely quoted caller context in the wrapper.
    for (index, certificate) in certificates.iter().enumerate() {
        if let Err(reason) =
            crate::fips::keys::check_certificate_public_key(certificate.as_ref(), "TLS certificate")
        {
            return Err(anyhow::anyhow!(
                "certificate record #{} of {}: {}",
                index + 1,
                label,
                reason
            ));
        }
    }

    Ok(certificates)
}

/// Return the first PEM private key (PKCS#1, PKCS#8, or SEC1) in `pem_data`,
/// or `None` when it holds no private-key record.
///
/// Non-key records before the key are skipped; a malformed record before the
/// first key is an error. This keeps the `Result<Option<_>>` contract of the
/// retired `rustls_pemfile::private_key` on top of the `rustls-pki-types` PEM
/// parser, which reports "no key" as [`pem::Error::NoItemsFound`] instead.
pub(crate) fn first_pem_private_key(
    pem_data: &[u8],
) -> Result<Option<PrivateKeyDer<'static>>, pem::Error> {
    match PrivateKeyDer::from_pem_slice(pem_data) {
        Ok(key) => Ok(Some(key)),
        Err(pem::Error::NoItemsFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Parse exactly one PEM private key with fixed, redacted diagnostics.
///
/// `PrivateKeyDer::from_pem_slice` returns after the first key, so iterate every
/// record instead to reject malformed trailing records and multiple keys.
pub(crate) fn parse_pem_private_key(
    pem_data: &[u8],
    label: &str,
    display_source: &str,
) -> Result<PrivateKeyDer<'static>, anyhow::Error> {
    let label = material_diagnostic_label(label);
    if pem_data.len() > MAX_PEM_MATERIAL_BYTES {
        return Err(anyhow::anyhow!(
            "{}: private-key material in {:?} exceeds the {} byte admission limit",
            label,
            display_source,
            MAX_PEM_MATERIAL_BYTES
        ));
    }

    let mut selected = None;
    for result in PrivateKeyDer::pem_slice_iter(pem_data) {
        match result {
            Ok(key) if selected.is_none() => selected = Some(key),
            Ok(_) => {
                return Err(anyhow::anyhow!(
                    "{}: {:?} contains more than one PEM private key",
                    label,
                    display_source
                ));
            }
            Err(_error) => {
                return Err(anyhow::anyhow!(
                    "{}: private key in {:?} is malformed",
                    label,
                    display_source
                ));
            }
        }
    }

    selected.ok_or_else(|| {
        anyhow::anyhow!(
            "{}: no PEM private key found in {:?}",
            label,
            display_source
        )
    })
}

/// Build an exclusive root store from already-decoded certificate records.
///
/// This is used by DER-native SPIFFE sources as well as the PEM wrapper below,
/// so every declared authority receives identical all-or-nothing admission and
/// fixed one-based attribution.
pub(crate) fn root_cert_store_from_certificates(
    certificates: impl IntoIterator<Item = CertificateDer<'static>>,
    label: &str,
    display_source: &str,
) -> Result<rustls::RootCertStore, anyhow::Error> {
    let label = material_diagnostic_label(label);
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0usize;
    let mut total_bytes = 0usize;
    for (index, certificate) in certificates.into_iter().enumerate() {
        if index >= MAX_PEM_CERTIFICATE_RECORDS {
            return Err(anyhow::anyhow!(
                "{}: trust bundle in {:?} exceeds the {} record admission limit",
                label,
                display_source,
                MAX_PEM_CERTIFICATE_RECORDS
            ));
        }
        total_bytes = total_bytes.saturating_add(certificate.as_ref().len());
        if total_bytes > MAX_PEM_MATERIAL_BYTES {
            return Err(anyhow::anyhow!(
                "{}: trust bundle in {:?} exceeds the {} byte admission limit",
                label,
                display_source,
                MAX_PEM_MATERIAL_BYTES
            ));
        }
        count = index + 1;
        roots.add(certificate).map_err(|_rejected_certificate| {
            anyhow::anyhow!(
                "{}: certificate record #{} in {:?} is not a usable trust root: {}",
                label,
                index + 1,
                display_source,
                PEM_TRUST_ROOT_ADMISSION_FAILURE_CLASS
            )
        })?;
    }
    if count == 0 {
        return Err(anyhow::anyhow!(
            "{}: no usable trust roots found in {:?}",
            label,
            display_source
        ));
    }
    Ok(roots)
}

/// Build an exclusive custom root store from a complete PEM bundle.
///
/// Every PEM record and every individual rustls root admission must succeed.
pub(crate) fn root_cert_store_from_pem_bundle(
    pem_data: &[u8],
    label: &str,
    display_source: &str,
) -> Result<rustls::RootCertStore, anyhow::Error> {
    let certificates = parse_pem_certificate_bundle(pem_data, label, display_source)?;
    root_cert_store_from_certificates(certificates, label, display_source)
}

/// Build a throwaway server config for listeners that must bind before real
/// dynamic TLS material exists. Callers should disable accepting handshakes
/// until the shared frontend TLS slot receives a real certificate.
pub(crate) fn temporary_disabled_listener_tls_config() -> Result<Arc<ServerConfig>, anyhow::Error> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
    let cert = params.self_signed(&key_pair)?;

    let cert_pem = cert.pem();
    let certs: Vec<_> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key_pem = key_pair.serialize_pem();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|_error| anyhow::anyhow!("temporary listener TLS key was not generated"))?;

    Ok(Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::fips::base_crypto_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| anyhow::anyhow!("failed to apply default TLS versions: {error}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|error| {
                anyhow::anyhow!("temporary listener TLS config is invalid: {error}")
            })?,
    ))
}

/// Accept a frontend TLS stream, optionally bounding the handshake duration.
///
/// The HTTP header read timeout starts only after TLS negotiation succeeds, so
/// TLS-capable listener surfaces must enforce this earlier deadline separately.
pub async fn accept_with_optional_timeout<S>(
    acceptor: &TlsAcceptor,
    stream: S,
    timeout_secs: u64,
    peer: &SocketAddr,
    record_mesh_mtls_metric: bool,
) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_with_optional_deadline(
        acceptor,
        stream,
        frontend_tls_handshake_deadline(timeout_secs),
        timeout_secs,
        peer,
        record_mesh_mtls_metric,
    )
    .await
}

/// Start-of-handshake deadline for `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS`.
///
/// `0` disables the clock and yields `None`. Computing the deadline once — and
/// then passing the *same* `Instant` to every stage of frontend TLS admission —
/// is what keeps the configured value a single end-to-end budget instead of a
/// per-stage allowance (issue #3619: a slow partial ClientHello consumed the
/// kTLS pre-handshake budget and the buffered fallback then started a fresh
/// full timer, so a stalled peer could hold a frontend slot for twice the
/// configured seconds).
pub fn frontend_tls_handshake_deadline(timeout_secs: u64) -> Option<tokio::time::Instant> {
    if timeout_secs == 0 {
        return None;
    }

    let now = tokio::time::Instant::now();
    Some(match now.checked_add(Duration::from_secs(timeout_secs)) {
        Some(deadline) => deadline,
        // A syntactically valid but unrepresentable operator timeout must not
        // panic a production connection task or turn into an unbounded clock.
        // An already-expired deadline preserves the fail-closed contract.
        None => now,
    })
}

/// Accept a frontend TLS stream bounded by an already-established deadline.
///
/// `budget_secs` is used only to describe the configured budget in the timeout
/// log line; the deadline is authoritative. An already-elapsed deadline fails
/// immediately with the same `TimedOut` error and the same single metric
/// record, which is the correct outcome when an earlier admission stage
/// consumed the whole budget.
pub async fn accept_with_optional_deadline<S>(
    acceptor: &TlsAcceptor,
    stream: S,
    deadline: Option<tokio::time::Instant>,
    budget_secs: u64,
    peer: &SocketAddr,
    record_mesh_mtls_metric: bool,
) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let accept_fut = acceptor.accept(stream);
    let result = if let Some(deadline) = deadline {
        match tokio::time::timeout_at(deadline, accept_fut).await {
            Ok(result) => result,
            Err(_) => {
                crate::data_path_metrics::record_frontend_tls_handshake_failure(
                    crate::data_path_metrics::FrontendTlsHandshakeFailure::Timeout,
                );
                if record_mesh_mtls_metric {
                    crate::plugins::mesh::prometheus_helpers::increment_mesh_mtls_handshake_failure(
                        "timeout",
                    );
                    crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                        crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundTls,
                        false,
                    );
                }
                warn!(
                    "Frontend TLS handshake timed out from {} after {}s",
                    peer.ip(),
                    budget_secs
                );
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "frontend TLS handshake timed out",
                ));
            }
        }
    } else {
        accept_fut.await
    };

    match result {
        Ok(stream) => {
            if record_mesh_mtls_metric {
                crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundTls,
                    true,
                );
            }
            Ok(stream)
        }
        Err(e) => {
            crate::data_path_metrics::record_frontend_tls_handshake_failure(
                crate::data_path_metrics::FrontendTlsHandshakeFailure::Error,
            );
            if record_mesh_mtls_metric {
                crate::plugins::mesh::prometheus_helpers::increment_mesh_mtls_handshake_failure(
                    "error",
                );
                crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundTls,
                    false,
                );
            }
            warn!("Frontend TLS handshake failed from {}: {}", peer.ip(), e);
            Err(e)
        }
    }
}

/// Seconds in one day, for revocation lead-time arithmetic.
const SECONDS_PER_DAY: i64 = 86_400;

/// Whole days from `now_unix` until `next_update_unix`, truncated toward zero.
///
/// Shared by the startup lead-time warnings and by the TLS inventory's
/// `days_until_next_update` so the log an operator reads and the field an
/// alert is built on can never disagree about the same material.
pub fn days_until_next_update(next_update_unix: i64, now_unix: i64) -> i64 {
    next_update_unix.saturating_sub(now_unix) / SECONDS_PER_DAY
}

/// Warn when revocation material is inside its lead-time window (issue #4505).
///
/// Expired revocation material is refused outright — at reload and at startup
/// alike — so this warning is the only advance notice an operator gets that a
/// refresh loop has stopped. It withholds the source display id (which can
/// still contain a configured filesystem path) and reports the remaining days;
/// it never renders CRL or OCSP bytes, issuer names, or serial numbers.
///
/// `warning_days == 0` disables the warning, matching
/// `FERRUM_TLS_CERT_EXPIRY_WARNING_DAYS`.
///
/// Returns whether the warning fired, so the periodic staple re-check
/// ([`crate::tls::ocsp_recheck`]) can report how many of the staples it still
/// tracks are inside the window without re-deriving the predicate.
pub(crate) fn warn_if_revocation_material_near_expiry(
    material_kind: &'static str,
    display_source_id: &str,
    next_update_unix: i64,
    warning_days: u64,
    now_unix: i64,
) -> bool {
    if warning_days == 0 {
        return false;
    }
    let remaining_days = days_until_next_update(next_update_unix, now_unix);
    if remaining_days > warning_days as i64 {
        return false;
    }
    warn!(
        revocation_material = material_kind,
        source = %crate::startup::sanitize_startup_scalar(display_source_id),
        days_until_next_update = remaining_days,
        warning_days,
        "Revocation material expires within the configured warning window. Ferrum refuses \
         expired revocation material at reload AND at startup, so a pod that restarts after \
         nextUpdate will not come back: refresh the material before then, or enable live \
         reload so a refreshed copy is adopted without a restart"
    );
    true
}

/// Load Certificate Revocation Lists from a PEM file.
///
/// The file may contain multiple `-----BEGIN X509 CRL-----` blocks.
/// Returns an empty Vec if `path` is `None`.
///
/// `expiry_warning_days` is `FERRUM_TLS_CRL_EXPIRY_WARNING_DAYS`: an accepted
/// source whose soonest `nextUpdate` falls inside that window is logged as a
/// warning. It never changes admission — an expired record is still refused.
pub fn load_crls(path: Option<&str>, expiry_warning_days: u64) -> Result<CrlList, anyhow::Error> {
    let Some(crl_source_raw) = path else {
        return Ok(Arc::new(Vec::new()));
    };

    let crl_source = CertSource::parse(crl_source_raw, MaterialKind::Crl);
    let material = load_material_blocking(&crl_source, MaterialKind::Crl).map_err(|error| {
        anyhow::anyhow!(
            "Failed to load CRL source: {}",
            material_load_error("FERRUM_TLS_CRL_FILE_PATH", error)
        )
    })?;

    let crls: Vec<CertificateRevocationListDer<'static>> =
        CertificateRevocationListDer::pem_slice_iter(material.bytes.expose_secret())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_error| {
                anyhow::anyhow!(
                    "`FERRUM_TLS_CRL_FILE_PATH`: Failed to parse CRL PEM blocks from {:?}: \
                     malformed PEM CRL record",
                    material.display_source_id
                )
            })?;

    if crls.is_empty() {
        return Err(anyhow::anyhow!(
            "`FERRUM_TLS_CRL_FILE_PATH`: No valid CRL entries found in {:?}. \
             Expected PEM blocks with `-----BEGIN X509 CRL-----`",
            material.display_source_id
        ));
    }

    // Temporal admission (issue #4297). A record outside its own validity
    // window refuses the WHOLE candidate: publishing the usable subset of a
    // multi-CRL source would silently drop revocations the operator declared.
    // On a live reload this `Err` is what keeps the last accepted generation,
    // verifier, and sessions in service.
    crl_policy::validate_crl_windows(&crls, "<redacted source>")
        .map_err(|error| anyhow::anyhow!("`FERRUM_TLS_CRL_FILE_PATH`: {}", error))?;

    // Lead-time notice (issue #4505). Admission has already proven every
    // record carries a `nextUpdate` still in the future, so the earliest one
    // is this source's refusal deadline.
    if let Some(next_update) = crl_policy::earliest_next_update_unix(&crls) {
        warn_if_revocation_material_near_expiry(
            "crl",
            &material.display_source_id,
            next_update,
            expiry_warning_days,
            ASN1Time::now().timestamp(),
        );
    }

    info!(
        "Loaded {} CRL(s) from {} for certificate revocation checking",
        crls.len(),
        crate::startup::sanitize_startup_scalar(&material.display_source_id)
    );
    Ok(Arc::new(crls))
}

/// Default number of days before expiration to emit a warning.
pub const DEFAULT_CERT_EXPIRY_WARNING_DAYS: u64 = 30;

/// TLS hardening policy parsed from environment variables.
#[derive(Debug, Clone)]
pub struct TlsPolicy {
    pub protocol_versions: Vec<&'static rustls::SupportedProtocolVersion>,
    pub crypto_provider: Arc<CryptoProvider>,
    pub prefer_server_cipher_order: bool,
    pub session_cache_size: usize,
    /// Early-data enablement / aspirational TLS byte limit.
    ///
    /// `0` = 0-RTT disabled (default). Any non-zero value means the operator
    /// opted in via `FERRUM_TLS_EARLY_DATA_METHODS`. Protocol-specific notes:
    /// - HTTP/3 (QUIC): rustls/quinn only accept `0` or `u32::MAX` for
    ///   `ServerConfig::max_early_data_size`. On a non-mTLS listener the H3
    ///   builder maps any non-zero policy value to `u32::MAX`; an mTLS listener
    ///   maps it to `0`. A finite QUIC TLS byte cap is not expressible.
    ///   Method-level admission remains Ferrum's gate.
    /// - HTTPS/H1/H2: `enable_early_data` currently keeps rustls 0-RTT
    ///   disabled until per-request early-data state is available, so this
    ///   finite aspirational size is not applied on the TCP TLS frontend.
    pub early_data_max_size: u32,
}

impl TlsPolicy {
    /// Build a TLS policy from environment configuration.
    pub fn from_env_config(env_config: &EnvConfig) -> Result<Self, anyhow::Error> {
        // Determine protocol versions
        let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
        let min = &env_config.tls_min_version;
        let max = &env_config.tls_max_version;

        if min == "1.2" && (max == "1.2" || max == "1.3") {
            versions.push(&rustls::version::TLS12);
        }
        if max == "1.3" {
            versions.push(&rustls::version::TLS13);
        }
        // Edge case: min=1.3, max=1.3 → TLS 1.3 only
        if min == "1.3" && max == "1.3" {
            versions.clear();
            versions.push(&rustls::version::TLS13);
        }

        if versions.is_empty() {
            return Err(anyhow::anyhow!(
                "No valid TLS versions selected (`FERRUM_TLS_MIN_VERSION`={:?}, `FERRUM_TLS_MAX_VERSION`={:?})",
                min,
                max
            ));
        }

        // The provider this build links (`ring`, or the AWS-LC-FIPS validated
        // module under `--features fips`). Suites and groups are resolved
        // *against* it rather than named through a provider-qualified constant
        // path, so one policy table serves both builds and an algorithm the
        // active provider does not implement is a configuration error rather
        // than a silent substitution.
        let base_provider = crate::fips::base_crypto_provider();

        // Build cipher suites
        let cipher_suites = if let Some(ref suites_str) = env_config.tls_cipher_suites {
            parse_cipher_suites(suites_str, &base_provider)?
        } else {
            default_cipher_suites(&base_provider)?
        };

        // Build key exchange groups
        let kx_groups = if let Some(ref curves_str) = env_config.tls_curves {
            parse_kx_groups(curves_str, &base_provider)?
        } else {
            default_kx_groups(&base_provider)?
        };
        check_kx_groups_usable(&kx_groups, &cipher_suites, &versions)?;

        // This event bypasses startup error rendering. Omit supplied selections
        // and scalars, including normalized aliases the secret sink cannot match.
        // Counts describe the policy without disclosing its configured values.
        info!(
            "TLS policy: version_count={} (`FERRUM_TLS_MIN_VERSION`, `FERRUM_TLS_MAX_VERSION`), \
             cipher_suite_count={} (`FERRUM_TLS_CIPHER_SUITES`), \
             group_count={} (`FERRUM_TLS_KEY_EXCHANGE_GROUPS`); \
             `FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER` value withheld",
            versions.len(),
            cipher_suites.len(),
            kx_groups.len()
        );

        // Build custom CryptoProvider
        let provider = CryptoProvider {
            cipher_suites,
            kx_groups,
            ..base_provider
        };

        // 0-RTT early data: when methods are configured, record a non-zero
        // aspirational TLS size (16 KiB, typical GET/HEAD). 0 = disabled (the
        // secure default). HTTP/3 maps any non-zero value to u32::MAX on a
        // non-mTLS listener because QUIC/rustls reject every other enabled
        // size; an mTLS listener maps it to 0. HTTPS currently ignores this
        // until per-request early-data state is available (see enable_early_data).
        let early_data_max_size = if env_config.tls_early_data_methods.is_empty() {
            0
        } else {
            16_384 // aspirational TCP TLS size; not a QUIC TLS byte cap
        };

        let policy = Self {
            protocol_versions: versions,
            crypto_provider: Arc::new(provider),
            prefer_server_cipher_order: env_config.tls_prefer_server_cipher_order,
            session_cache_size: env_config.tls_session_cache_size,
            early_data_max_size,
        };

        // Last gate before any listener or backend client is built from this
        // policy. Every Ferrum-owned rustls configuration derives from a
        // `TlsPolicy`, so screening here covers frontend, admin, backend,
        // CP/DP, mesh, and HTTP/3 alike — including after a live reload, which
        // rebuilds through this same constructor.
        crate::fips::policy::check_tls_policy(&policy).map_err(|e| anyhow::anyhow!(e))?;

        Ok(policy)
    }
}

/// Preference-ordered default cipher suites for an ordinary (non-FIPS) build.
///
/// Prefer AES-128-GCM before AES-256-GCM. AES-128-GCM, AES-256-GCM, and
/// ChaCha20-Poly1305 are modern AEAD suites; the default order favors cheaper
/// record processing while keeping AES-256 available for peers/operators that
/// require it.
const DEFAULT_CIPHER_SUITE_ORDER: &[rustls::CipherSuite] = &[
    // TLS 1.3
    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    // TLS 1.2
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

/// Preference-ordered default key-exchange groups for an ordinary build.
const DEFAULT_KX_GROUP_ORDER: &[rustls::NamedGroup] =
    &[rustls::NamedGroup::X25519, rustls::NamedGroup::secp256r1];

/// Default secure cipher suites, resolved against the active provider.
///
/// While FIPS mode is enforced the defaults narrow to the approved AEAD set
/// (`crate::fips::policy::FIPS_DEFAULT_CIPHER_SUITES`), which drops
/// ChaCha20-Poly1305. Taking the ordinary defaults there would make a
/// default-configured FIPS gateway fail its own admission check at startup —
/// correct, but a needlessly hostile first experience for a configuration the
/// operator never wrote.
fn default_cipher_suites(
    provider: &CryptoProvider,
) -> Result<Vec<rustls::SupportedCipherSuite>, anyhow::Error> {
    let preferred = if crate::fips::is_enforcing() {
        crate::fips::policy::FIPS_DEFAULT_CIPHER_SUITES
    } else {
        DEFAULT_CIPHER_SUITE_ORDER
    };
    let suites: Vec<rustls::SupportedCipherSuite> = preferred
        .iter()
        .filter_map(|id| lookup_cipher_suite(provider, *id))
        .collect();
    if suites.is_empty() {
        return Err(anyhow::anyhow!(
            "the active crypto provider implements none of the default Ferrum cipher suites; this \
             indicates a build whose crypto features are inconsistent"
        ));
    }
    Ok(suites)
}

/// Default key exchange groups, resolved against the active provider.
///
/// While FIPS mode is enforced the defaults narrow to P-256/P-384: ECDH over
/// Curve25519 is not an approved SP 800-56A scheme, so X25519 cannot be a FIPS
/// default even though it is Ferrum's ordinary first preference.
fn default_kx_groups(
    provider: &CryptoProvider,
) -> Result<Vec<&'static dyn rustls::crypto::SupportedKxGroup>, anyhow::Error> {
    let preferred = if crate::fips::is_enforcing() {
        crate::fips::policy::FIPS_DEFAULT_KX_GROUPS
    } else {
        DEFAULT_KX_GROUP_ORDER
    };
    let groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = preferred
        .iter()
        .filter_map(|name| lookup_kx_group(provider, *name))
        .collect();
    if groups.is_empty() {
        return Err(anyhow::anyhow!(
            "the active crypto provider implements none of the default Ferrum key-exchange groups; \
             this indicates a build whose crypto features are inconsistent"
        ));
    }
    Ok(groups)
}

/// Find a cipher suite in a provider by its registry identifier.
///
/// Ferrum names suites by identifier rather than through a provider-qualified
/// constant path (`rustls::crypto::ring::cipher_suite::…`) so that one table
/// serves both the ordinary and the FIPS build. A `None` here means the active
/// provider does not implement the suite, which callers turn into an explicit
/// configuration error — never a silent substitution.
fn lookup_cipher_suite(
    provider: &CryptoProvider,
    id: rustls::CipherSuite,
) -> Option<rustls::SupportedCipherSuite> {
    provider
        .cipher_suites
        .iter()
        .find(|suite| suite.suite() == id)
        .copied()
}

/// Find a key-exchange group in a provider by its named-group identifier.
fn lookup_kx_group(
    provider: &CryptoProvider,
    name: rustls::NamedGroup,
) -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
    provider
        .kx_groups
        .iter()
        .find(|group| group.name() == name)
        .copied()
}

/// Parse comma-separated cipher suite names (OpenSSL naming convention) into rustls suites.
fn parse_cipher_suites(
    input: &str,
    provider: &CryptoProvider,
) -> Result<Vec<rustls::SupportedCipherSuite>, anyhow::Error> {
    let mut suites = Vec::new();
    for name in input.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let id = match name {
            // TLS 1.3
            "TLS_AES_256_GCM_SHA384" => rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            "TLS_AES_128_GCM_SHA256" => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            "TLS_CHACHA20_POLY1305_SHA256" => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            // TLS 1.2 (OpenSSL naming)
            "ECDHE-ECDSA-AES256-GCM-SHA384" => {
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            }
            "ECDHE-RSA-AES256-GCM-SHA384" => {
                rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            }
            "ECDHE-ECDSA-AES128-GCM-SHA256" => {
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            }
            "ECDHE-RSA-AES128-GCM-SHA256" => {
                rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            }
            "ECDHE-ECDSA-CHACHA20-POLY1305" => {
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            }
            "ECDHE-RSA-CHACHA20-POLY1305" => {
                rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            }
            unknown => {
                return Err(anyhow::anyhow!(
                    "`FERRUM_TLS_CIPHER_SUITES`: Unknown cipher suite {:?}. Supported TLS 1.3: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`. \
                 Supported TLS 1.2: `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`, \
                 `ECDHE-ECDSA-CHACHA20-POLY1305`, `ECDHE-RSA-CHACHA20-POLY1305`, \
                 `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`",
                    unknown
                ));
            }
        };
        // A suite Ferrum knows by name but the active provider does not
        // implement is rejected here rather than dropped. Silently thinning an
        // operator's explicit suite list is how a FIPS build would end up
        // negotiating something the operator did not choose.
        let suite = lookup_cipher_suite(provider, id).ok_or_else(|| {
            anyhow::anyhow!(
                "`FERRUM_TLS_CIPHER_SUITES`: Cipher suite {:?} is not implemented by the crypto provider in this build. See \
                 `docs/fips.md` for the suites available in a FIPS build.",
                name
            )
        })?;
        suites.push(suite);
    }
    if suites.is_empty() {
        return Err(anyhow::anyhow!(
            "`FERRUM_TLS_CIPHER_SUITES`: No cipher suites specified"
        ));
    }
    Ok(suites)
}

/// Parse comma-separated curve/key-exchange group names.
///
/// Resolution goes through [`crate::fips::selectable_kx_group`], so a list may
/// name the post-quantum hybrid the base provider does not carry on the
/// ordinary build. The defaults never do ([`default_kx_groups`]).
fn parse_kx_groups(
    input: &str,
    provider: &CryptoProvider,
) -> Result<Vec<&'static dyn rustls::crypto::SupportedKxGroup>, anyhow::Error> {
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    for name in input.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let group_name = match name.to_lowercase().as_str() {
            "x25519" => rustls::NamedGroup::X25519,
            "secp256r1" | "p-256" | "p256" => rustls::NamedGroup::secp256r1,
            "secp384r1" | "p-384" | "p384" => rustls::NamedGroup::secp384r1,
            "x25519mlkem768" => rustls::NamedGroup::X25519MLKEM768,
            unknown => {
                return Err(anyhow::anyhow!(
                    "`FERRUM_TLS_KEY_EXCHANGE_GROUPS`: Unknown curve/group {:?}. Supported: `X25519`, `secp256r1` (`P-256`), `secp384r1` (`P-384`), `X25519MLKEM768`",
                    unknown
                ));
            }
        };
        let group = crate::fips::selectable_kx_group(provider, group_name).ok_or_else(|| {
            anyhow::anyhow!(
                "`FERRUM_TLS_KEY_EXCHANGE_GROUPS`: Curve/group {:?} is not implemented by the crypto provider in this build. See \
                 `docs/fips.md` for the groups available in a FIPS build.",
                name
            )
        })?;
        groups.push(group);
    }
    if groups.is_empty() {
        return Err(anyhow::anyhow!(
            "`FERRUM_TLS_KEY_EXCHANGE_GROUPS`: No curves/groups specified"
        ));
    }
    Ok(groups)
}

/// Refuse a policy none of whose groups works at any TLS version it can negotiate.
///
/// The post-quantum hybrid is defined for TLS 1.3 only. rustls accepts such a
/// configuration (it checks key-exchange families, not versions) and then fails
/// every handshake, so the mistake has to be caught here. A version counts only
/// if a configured suite belongs to it, because rustls negotiates no other. A
/// policy with no such version is not this check's to judge.
fn check_kx_groups_usable(
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    suites: &[rustls::SupportedCipherSuite],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<(), anyhow::Error> {
    let negotiable: Vec<rustls::ProtocolVersion> = versions
        .iter()
        .map(|version| version.version)
        .filter(|version| suites.iter().any(|s| s.version().version == *version))
        .collect();
    let usable = negotiable.iter().any(|version| {
        groups
            .iter()
            .any(|group| group.usable_for_version(*version))
    });
    if usable || negotiable.is_empty() {
        return Ok(());
    }
    Err(anyhow::anyhow!(
        "`FERRUM_TLS_KEY_EXCHANGE_GROUPS`: every configured group requires TLS 1.3 \
         (`X25519MLKEM768` does not exist in TLS 1.2), but `FERRUM_TLS_MAX_VERSION` and \
         `FERRUM_TLS_CIPHER_SUITES` leave only TLS 1.2, so no handshake could complete. Add \
         `X25519`, `secp256r1`, or `secp384r1`, or allow TLS 1.3"
    ))
}

/// Load TLS server configuration with optional client certificate verification
/// and TLS hardening policy.
///
/// Checks certificate expiration: expired certs are rejected, certs expiring
/// within `cert_expiry_warning_days` emit a warning log.
#[allow(clippy::too_many_arguments)]
pub fn load_tls_config_with_client_auth(
    cert_path: &str,
    key_path: &str,
    client_ca_bundle_path: Option<&str>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    load_tls_config_with_client_auth_and_ocsp(
        cert_path,
        key_path,
        client_ca_bundle_path,
        None,
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        revocation_expiry_warning_days,
        crls,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn load_tls_config_with_client_auth_and_ocsp(
    cert_path: &str,
    key_path: &str,
    client_ca_bundle_path: Option<&str>,
    ocsp_response_source: Option<&str>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    load_frontend_tls_candidate_from_paths(
        cert_path,
        key_path,
        client_ca_bundle_path,
        ocsp_response_source,
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        revocation_expiry_warning_days,
        crls,
        None,
    )
    .map(|candidate| candidate.config)
}

/// [`load_tls_config_with_client_auth_and_ocsp`] that also returns the accepted
/// candidate's client-certificate verifier and trust identity (issue #3857).
///
/// Startup callers that later arm a client-trust scope must use this rather
/// than re-reading the client-CA source afterwards: a re-read can observe a
/// *different* generation than the `ServerConfig` the listener actually serves,
/// which understates the baseline and lets the first real withdrawal compare
/// equal and escape.
#[allow(clippy::too_many_arguments)]
pub fn load_frontend_tls_candidate_from_paths(
    cert_path: &str,
    key_path: &str,
    client_ca_bundle_path: Option<&str>,
    ocsp_response_source: Option<&str>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    handshake_scope: Option<client_trust::ClientTrustScope>,
) -> Result<FrontendTlsCandidate, anyhow::Error> {
    let cert_source = CertSource::parse(cert_path, MaterialKind::Cert);
    let key_source = CertSource::parse(key_path, MaterialKind::Key);
    let client_ca_source =
        client_ca_bundle_path.map(|source| CertSource::parse(source, MaterialKind::CaBundle));
    let ocsp_source =
        ocsp_response_source.map(|source| CertSource::parse(source, MaterialKind::Ocsp));

    load_frontend_tls_candidate(
        &cert_source,
        &key_source,
        client_ca_source.as_ref(),
        ocsp_source.as_ref(),
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        revocation_expiry_warning_days,
        crls,
        handshake_scope,
    )
}

/// Load TLS server configuration from polymorphic cert/key sources.
///
/// Existing path strings are parsed as [`CertSource::Path`]. Inline PEM is
/// accepted without writing temporary files, and `file://` URIs share the same
/// file loader.
#[allow(clippy::too_many_arguments)]
pub fn load_tls_config_with_client_auth_from_sources(
    cert_source: &CertSource,
    key_source: &CertSource,
    client_ca_bundle_source: Option<&CertSource>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    load_tls_config_with_client_auth_from_sources_and_ocsp(
        cert_source,
        key_source,
        client_ca_bundle_source,
        None,
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        revocation_expiry_warning_days,
        crls,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn load_tls_config_with_client_auth_from_sources_and_ocsp(
    cert_source: &CertSource,
    key_source: &CertSource,
    client_ca_bundle_source: Option<&CertSource>,
    ocsp_response_source: Option<&CertSource>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    load_frontend_tls_candidate(
        cert_source,
        key_source,
        client_ca_bundle_source,
        ocsp_response_source,
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        revocation_expiry_warning_days,
        crls,
        None,
    )
    .map(|candidate| candidate.config)
}

/// The client-certificate verifier of one accepted frontend candidate, paired
/// with the semantic trust identity of **the exact bytes it was compiled from**
/// (issue #3857).
///
/// The pairing is the whole point: a listener that installs `verifier` and
/// publishes `material` cannot describe a generation it is not actually
/// enforcing. Any consumer that would otherwise re-read the client-CA source or
/// reuse a startup CRL clone must take both halves from one value of this type.
/// The captured verifier is the inner WebPki object; rustls `ServerConfig`s
/// for armed scopes wrap it with [`client_trust::bind_live_handshake_verifier`]
/// so handshake-time verification reads the live published verifier and
/// CertificateRequest CA-name hints stay generation-neutral.
#[derive(Clone)]
pub struct AcceptedClientTrust {
    /// The verifier installed for this candidate, or `None` when the surface
    /// performs no client-certificate authentication (no client-CA source, or
    /// verification explicitly disabled).
    pub verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    /// Semantic client-CA / CRL identity of exactly the material `verifier` was
    /// built from.
    pub material: client_trust::ClientTrustMaterial,
    /// Whether `verifier` enforces a nonempty CRL set. A second family that
    /// adopts the verifier (the HTTP/3 endpoint) must then disable session
    /// resumption too, so every handshake reaches the CRL expiry check
    /// (issue #6538). Always `false` when `verifier` is `None`.
    pub crls_enforced: bool,
}

impl std::fmt::Debug for AcceptedClientTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No certificate field, path, or digest — only whether client
        // authentication is armed at all.
        f.debug_struct("AcceptedClientTrust")
            .field("client_auth", &self.verifier.is_some())
            .finish()
    }
}

/// One accepted frontend TLS candidate: the rebuilt `ServerConfig` plus the
/// client-certificate verifier and semantic client-CA / CRL identity of **the
/// same load** (issue #3857).
///
/// The trust identity is captured from the bytes this call actually verified, so
/// the generation an established transport is fenced against can never describe
/// a different snapshot than the one served. Re-reading the client-CA source
/// after the swap to derive it would race the next rotation and could publish a
/// generation for material that was never in force.
pub struct FrontendTlsCandidate {
    /// The rebuilt server configuration.
    pub config: Arc<ServerConfig>,
    /// Verifier + semantic identity of the same accepted material.
    pub client_trust: AcceptedClientTrust,
}

/// [`load_tls_config_with_client_auth_from_sources_and_ocsp`] that also returns
/// the accepted candidate's client-trust identity.
#[allow(clippy::too_many_arguments)]
pub fn load_frontend_tls_candidate(
    cert_source: &CertSource,
    key_source: &CertSource,
    client_ca_bundle_source: Option<&CertSource>,
    ocsp_response_source: Option<&CertSource>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    revocation_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    handshake_scope: Option<client_trust::ClientTrustScope>,
) -> Result<FrontendTlsCandidate, anyhow::Error> {
    let cert_material = load_material_blocking(cert_source, MaterialKind::Cert)
        .map_err(|error| material_load_error("server TLS cert", error))?;

    check_cert_expiry_from_pem_bytes(
        cert_material.bytes.expose_secret(),
        "server TLS cert",
        &cert_material.display_source_id,
        cert_expiry_warning_days,
    )?;

    let cert_chain = parse_pem_certificate_bundle(
        cert_material.bytes.expose_secret(),
        "server TLS cert",
        &cert_material.display_source_id,
    )?;

    // Issue #4300: a stapled response is only admitted after it has been bound
    // to *this* leaf and issuer. Accepting arbitrary bytes here made a reload
    // able to publish a staple that strict clients abort on, while the log said
    // the response had loaded successfully.
    let mut accepted_staple: Option<crate::tls::ocsp_recheck::AcceptedStaple> = None;
    let ocsp_response = match ocsp_response_source {
        Some(source) => {
            let material = load_material_blocking(source, MaterialKind::Ocsp)
                .map_err(|error| material_load_error("server TLS OCSP response", error))?;
            let bytes = material.bytes.expose_secret().to_vec();
            // One shared "accept a staple" contract for every certificate
            // source (issue #4773, refs #4792): validation, the acceptance
            // record, and the lead-time notice all live in
            // `crate::tls::ocsp_recheck`, and the value it returns is the only
            // thing the periodic re-check can be armed with.
            accepted_staple = Some(crate::tls::ocsp_recheck::accept_stapled_response(
                &bytes,
                &cert_chain,
                crate::tls::ocsp_recheck::StapleTarget::ConfiguredListener,
                source.source_id(),
                material.display_source_id.clone(),
                revocation_expiry_warning_days,
            )?);
            bytes
        }
        None => Vec::new(),
    };

    let ServerCertResolverLoad {
        resolver: cert_resolver,
        key_source_id,
    } = load_server_cert_resolver(
        cert_chain,
        key_source,
        ocsp_response,
        tls_policy.crypto_provider.as_ref(),
    )?;

    // Issue #4505 item 4: hand the exact resolver this candidate installs to
    // the periodic re-check, which retires the staple once it reaches
    // `nextUpdate`.
    if let Some(accepted_staple) = accepted_staple {
        accepted_staple.enroll(&cert_resolver);
    }
    let cert_resolver: Arc<dyn rustls::server::ResolvesServerCert> = cert_resolver;

    let mut client_trust = None;
    let config = finish_frontend_server_config_capturing_trust(
        cert_resolver,
        client_ca_bundle_source,
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        crls,
        &cert_material.display_source_id,
        &key_source_id,
        handshake_scope,
        Some(&mut client_trust),
    )?;
    // The capture is unconditional inside the builder, so the only way this is
    // `None` is a refactor that stopped threading it. Fail closed rather than
    // publishing an empty (maximally-withdrawing) identity.
    let client_trust = client_trust.ok_or_else(|| {
        anyhow::anyhow!("frontend TLS candidate did not capture a client-trust identity")
    })?;
    Ok(FrontendTlsCandidate {
        config,
        client_trust,
    })
}

/// Build the frontend/admin rustls `ServerConfig` around an already-constructed
/// certificate resolver.
///
/// Split out so the single-certificate path and the Gateway multi-certificate
/// SNI path (`crate::tls::multi_cert`) share ONE definition of client-auth
/// admission, CRL wiring, ALPN, resumption, and the `max_early_data_size = 0`
/// default. Only the resolver differs between them; letting the two diverge
/// would mean a Gateway-delivered listener silently getting different client
/// verification or 0-RTT posture from an operator-configured one.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_frontend_server_config(
    cert_resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    client_ca_bundle_source: Option<&CertSource>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    cert_source_display: &str,
    key_source_display: &str,
    handshake_scope: Option<client_trust::ClientTrustScope>,
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    finish_frontend_server_config_capturing_trust(
        cert_resolver,
        client_ca_bundle_source,
        no_verify,
        tls_policy,
        cert_expiry_warning_days,
        crls,
        cert_source_display,
        key_source_display,
        handshake_scope,
        None,
    )
}

/// [`finish_frontend_server_config`] with an optional out-parameter for the
/// accepted candidate's client-certificate verifier and trust identity
/// (issue #3857).
///
/// Both halves are derived from the exact client-CA bytes this call loaded and
/// verified, together with the exact CRL list compiled into the verifier — the
/// only point where they are known to belong to one accepted generation. When
/// no verifier is constructed (`no_verify`, or no client-CA source), the
/// captured identity is the empty/unarmed one regardless of any globally loaded
/// CRL list: those CRLs are not compiled into a verifier on this listener. The
/// captured verifier is the inner WebPki object handed to
/// `client_trust_out`. When `handshake_scope` is set, the returned
/// `ServerConfig` installs a live wrapper around that object so a stale
/// snapshot still consults the published verifier at handshake time, with
/// generation-neutral CertificateRequest CA-name hints. A second
/// family that adopts the inner verifier (the HTTP/3 endpoint) wraps it for
/// its own scope instead of rebuilding one from an independently re-read source.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_frontend_server_config_capturing_trust(
    cert_resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    client_ca_bundle_source: Option<&CertSource>,
    no_verify: bool,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    cert_source_display: &str,
    key_source_display: &str,
    handshake_scope: Option<client_trust::ClientTrustScope>,
    client_trust_out: Option<&mut Option<AcceptedClientTrust>>,
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    let builder = ServerConfig::builder_with_provider(tls_policy.crypto_provider.clone())
        .with_protocol_versions(&tls_policy.protocol_versions)
        .map_err(|e| anyhow::anyhow!("Failed to set TLS protocol versions: {}", e))?;

    // Materialize every declared client CA even when no-verify disables use of
    // the resulting verifier. An explicit malformed or unusable source remains
    // a configuration error rather than being silently ignored.
    let client_ca = client_ca_bundle_source
        .map(|ca_bundle_source| {
            let ca_material = load_material_blocking(ca_bundle_source, MaterialKind::CaBundle)
                .map_err(|error| material_load_error("client CA bundle", error))?;
            check_cert_expiry_from_pem_bytes(
                ca_material.bytes.expose_secret(),
                "client CA bundle",
                &ca_material.display_source_id,
                cert_expiry_warning_days,
            )?;
            let roots = root_cert_store_from_pem_bundle(
                ca_material.bytes.expose_secret(),
                "client CA bundle",
                &ca_material.display_source_id,
            )?;
            Ok::<_, anyhow::Error>((ca_material, roots))
        })
        .transpose()?;

    // Build the client-certificate verifier BEFORE the `ServerConfig`, so the
    // exact object installed below is also the object handed to
    // `client_trust_out`. A second family that adopts it (the HTTP/3 endpoint)
    // then enforces the same anchors and the same CRLs the identity describes,
    // instead of a set re-read at some later instant.
    let (client_ca_material, client_auth_roots) = match client_ca {
        Some((ca_material, roots)) => (Some(ca_material), Some(roots)),
        None => (None, None),
    };
    let client_cert_verifier = match (no_verify, client_auth_roots) {
        (false, Some(client_auth_roots)) => {
            info!(
                "TLS configuration loaded with client certificate verification from cert source: {}, key source: {}, client CA source: {} (roots: {})",
                crate::startup::sanitize_startup_scalar(cert_source_display),
                crate::startup::sanitize_startup_scalar(key_source_display),
                crate::startup::sanitize_startup_scalar(
                    client_ca_material
                        .as_ref()
                        .map_or("<none>", |material| material.display_source_id.as_str())
                ),
                client_auth_roots.len()
            );

            let mut verifier_builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(client_auth_roots),
                tls_policy.crypto_provider.clone(),
            );
            verifier_builder = crl_policy::apply_client_crl_policy(verifier_builder, crls);
            if !crls.is_empty() {
                info!(
                    "Client certificate CRL checking enabled ({} CRL(s))",
                    crls.len()
                );
            }
            Some(verifier_builder.build().map_err(|e| {
                anyhow::anyhow!("Failed to build client certificate verifier: {}", e)
            })?)
        }
        _ => None,
    };
    let client_auth_enforced = client_cert_verifier.is_some();

    if let Some(out) = client_trust_out {
        // Unarmed when `no_verify` is set or no client-CA source was configured:
        // no transport on this listener can hold a client-certificate trust
        // decision. Global CRLs then have nothing to bind to — summarizing them
        // would fail closed on missing signers, or publish revocation identity
        // the handshake never enforces. The empty identity is a subset of
        // everything and cannot be read as a withdrawal. Only an actually
        // constructed verifier may summarize its exact client-CA bytes and CRLs.
        let material = if client_auth_enforced {
            client_trust::ClientTrustMaterial::from_parts(
                client_ca_material
                    .as_ref()
                    .map(|material| material.bytes.expose_secret()),
                crls,
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
        } else {
            client_trust::ClientTrustMaterial::default()
        };
        *out = Some(AcceptedClientTrust {
            verifier: client_cert_verifier.clone(),
            material,
            crls_enforced: client_auth_enforced && !crls.is_empty(),
        });
    }

    let mut config = if no_verify {
        // No verification mode (for testing only)
        warn!(
            "TLS configuration loaded with certificate verification DISABLED (testing mode) from cert source: {}, key source: {}",
            crate::startup::sanitize_startup_scalar(cert_source_display),
            crate::startup::sanitize_startup_scalar(key_source_display)
        );

        builder
            .with_no_client_auth()
            .with_cert_resolver(cert_resolver)
    } else if let Some(client_cert_verifier) = client_cert_verifier {
        let installed = match handshake_scope {
            Some(scope) => client_trust::bind_live_handshake_verifier(scope, client_cert_verifier),
            None => client_cert_verifier,
        };
        builder
            .with_client_cert_verifier(installed)
            .with_cert_resolver(cert_resolver)
    } else {
        // No client certificate verification
        info!(
            "TLS configuration loaded without client certificate verification from cert source: {}, key source: {}",
            crate::startup::sanitize_startup_scalar(cert_source_display),
            crate::startup::sanitize_startup_scalar(key_source_display)
        );

        builder
            .with_no_client_auth()
            .with_cert_resolver(cert_resolver)
    };

    // Prefer server cipher order for TLS 1.2 negotiation
    config.ignore_client_order = tls_policy.prefer_server_cipher_order;

    // Advertise HTTP/2 and HTTP/1.1 via ALPN so clients can negotiate HTTP/2
    // over TLS. `acme-tls/1` is last so normal clients that also offer h2/h1
    // do not accidentally negotiate the ACME validation protocol.
    config.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        crate::tls::acme::TLS_ALPN01_PROTOCOL.to_vec(),
    ];

    // Enable TLS session resumption for reduced handshake latency on reconnections.
    // Stateless tickets (TLS 1.3): server encrypts session state into the ticket,
    // no server-side storage needed. Tickets rotate keys every 6 hours automatically.
    // Stateful cache (TLS 1.2 fallback): configurable LRU for session ID resumption.
    match crate::fips::ticketer() {
        Ok(ticketer) => {
            config.ticketer = ticketer;
        }
        Err(e) => {
            warn!(
                "Failed to create TLS session ticket rotator, resumption will use stateful cache only: {}",
                e
            );
        }
    }
    config.session_storage =
        rustls::server::ServerSessionMemoryCache::new(tls_policy.session_cache_size);

    // TLS 1.3 0-RTT early data: explicitly disabled in this shared function.
    // This function is used for both proxy frontend and admin HTTPS listeners.
    // 0-RTT must NOT be enabled on admin listeners (no 425 guard there), so we
    // always set 0 here. Proxy-specific call sites apply early_data_max_size
    // via Arc::get_mut() after this returns — see modes/*.rs.
    config.max_early_data_size = 0;
    // Resumed TLS 1.2/1.3 handshakes do not re-run client-certificate
    // verification, so resumption is disabled whenever a later handshake must
    // reach the verifier:
    //
    // - the verifier enforces a nonempty CRL set (issue #6538). Its
    //   `nextUpdate` check runs only on a full handshake, so without this a
    //   client admitted before a CRL expired could keep resuming afterwards,
    //   including on a static listener without live reload.
    // - the listener is bound to a client-trust scope (`handshake_scope` is set
    //   only under `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED`), so an accepted
    //   client-CA or CRL withdrawal can land mid-life and the next handshake
    //   must meet the accepted verifier, not a session from the withdrawn
    //   generation.
    //
    // A static mTLS listener without CRLs keeps normal resumption: nothing it
    // enforces can change or expire while the process runs.
    if client_auth_enforced && (handshake_scope.is_some() || !crls.is_empty()) {
        disable_server_session_resumption(&mut config);
    }

    Ok(Arc::new(config))
}

struct ServerCertResolverLoad {
    /// The concrete resolver, not an `Arc<dyn ResolvesServerCert>`.
    ///
    /// The stapled-OCSP re-check (issue #4505) has to retire the staple on the
    /// exact resolver the published `ServerConfig` serves, so the caller keeps
    /// the concrete handle and coerces a clone of it for rustls.
    resolver: Arc<crate::tls::acme::AcmeTlsAlpnResolver>,
    key_source_id: String,
}

fn load_server_cert_resolver(
    cert_chain: Vec<CertificateDer<'static>>,
    key_source: &CertSource,
    ocsp_response: Vec<u8>,
    crypto_provider: &CryptoProvider,
) -> Result<ServerCertResolverLoad, anyhow::Error> {
    if let Some(uri) = pkcs11_key_uri(key_source) {
        let resolver = acme_tls_alpn_pkcs11_cert_resolver(cert_chain, uri, ocsp_response)?;
        return Ok(ServerCertResolverLoad {
            resolver,
            key_source_id: uri.source_id(),
        });
    }

    let key_material = load_material_blocking(key_source, MaterialKind::Key)
        .map_err(|error| material_load_error("server TLS private key", error))?;
    let key = parse_pem_private_key(
        key_material.bytes.expose_secret(),
        "server TLS private key",
        &key_material.display_source_id,
    )?;
    let resolver = acme_tls_alpn_cert_resolver(cert_chain, key, ocsp_response, crypto_provider)?;
    Ok(ServerCertResolverLoad {
        resolver,
        key_source_id: key_material.display_source_id,
    })
}

fn pkcs11_key_uri(source: &CertSource) -> Option<&CertSourceUri> {
    match source {
        CertSource::Uri(uri) if uri.scheme == SourceScheme::Pkcs11 => Some(uri),
        _ => None,
    }
}

fn acme_tls_alpn_cert_resolver(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ocsp_response: Vec<u8>,
    crypto_provider: &CryptoProvider,
) -> Result<Arc<crate::tls::acme::AcmeTlsAlpnResolver>, anyhow::Error> {
    let mut certified_key = rustls::sign::CertifiedKey::from_der(cert_chain, key, crypto_provider)
        .map_err(|error| {
            anyhow::anyhow!("server TLS cert and key do not form a valid pair: {error}")
        })?;
    if !ocsp_response.is_empty() {
        certified_key.ocsp = Some(ocsp_response);
    }
    Ok(Arc::new(crate::tls::acme::AcmeTlsAlpnResolver::new(
        Arc::new(certified_key),
    )))
}

#[cfg(feature = "pkcs11")]
fn acme_tls_alpn_pkcs11_cert_resolver(
    cert_chain: Vec<CertificateDer<'static>>,
    uri: &CertSourceUri,
    ocsp_response: Vec<u8>,
) -> Result<Arc<crate::tls::acme::AcmeTlsAlpnResolver>, anyhow::Error> {
    let mut certified_key =
        crate::tls::pkcs11::certified_key_from_uri(cert_chain, uri).map_err(|error| {
            anyhow::anyhow!(
                "Failed to configure `server TLS private key` from PKCS#11 source {:?}: token key configuration failed: {:?}",
                uri.source_id(),
                error.to_string()
            )
        })?;
    if !ocsp_response.is_empty() {
        certified_key.ocsp = Some(ocsp_response);
    }
    Ok(Arc::new(crate::tls::acme::AcmeTlsAlpnResolver::new(
        Arc::new(certified_key),
    )))
}

#[cfg(not(feature = "pkcs11"))]
fn acme_tls_alpn_pkcs11_cert_resolver(
    _cert_chain: Vec<CertificateDer<'static>>,
    uri: &CertSourceUri,
    _ocsp_response: Vec<u8>,
) -> Result<Arc<crate::tls::acme::AcmeTlsAlpnResolver>, anyhow::Error> {
    Err(anyhow::anyhow!(
        "PKCS#11 TLS key source {:?} requires building ferrum-edge with the `pkcs11` Cargo feature",
        uri.source_id()
    ))
}

/// Client authentication policy for mesh frontend TLS configs.
///
/// Maps from the mesh PeerAuthentication `MtlsMode` to rustls verifier
/// behavior:
/// - `Required`: `WebPkiClientVerifier` without `.allow_unauthenticated()`
///   (TLS handshake fails if no client cert).
/// - `Optional`: `WebPkiClientVerifier` with `.allow_unauthenticated()`
///   (client cert verified when present, TLS clients with no cert accepted).
/// - `None`: `with_no_client_auth()` (no CertificateRequest sent — server
///   TLS only). Used when PeerAuthentication is `Permissive` but no client
///   CA bundle is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshClientAuth {
    /// Require a valid client certificate (Strict mTLS).
    Required,
    /// Request a client certificate but accept TLS connections without one
    /// (Permissive). When the client presents a cert, it is verified against
    /// the gateway SVID trust-domain verifier when present, otherwise the
    /// operator client CA bundle. A cert-less peer is still admitted.
    Optional,
    /// Do not request client certificates at all. Selected when
    /// PeerAuthentication is Permissive but there is no trust anchor at all —
    /// neither `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` nor gateway SVID
    /// material. The server still terminates TLS, but never asks the client to
    /// authenticate, so no peer identity can be verified or recorded. When
    /// either trust anchor exists, Permissive uses [`MeshClientAuth::Optional`]
    /// instead so an offered cert is verified and its SPIFFE identity recorded.
    None,
}

/// Server certificate source for mesh frontend TLS.
///
/// PeerAuthentication live reload is allowed to rebuild the mTLS mode and
/// client-CA verifier; the server credential is either **static** operator
/// material (parsed once — a later reload never incidentally re-reads changed
/// cert/key files from disk; the operator owns rotation) or the
/// **gateway-SVID-backed** source, which resolves live from the shared
/// rotating SVID slot so a configured SVID rotation reaches the inbound
/// listener without a restart.
pub struct MeshServerIdentity {
    cert_path: String,
    key_path: String,
    source: MeshServerCertSource,
}

enum MeshServerCertSource {
    /// Operator-supplied static material (explicit `FERRUM_FRONTEND_TLS_*`).
    Static {
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    },
    /// Gateway-SVID-backed: the server cert resolves per handshake from the
    /// same `SharedSvidBundle` slot the SVID source watcher rotates, so the
    /// inbound listener presents the CURRENT leaf, not the startup one.
    SvidRotating {
        bundle: crate::identity::SharedSvidBundle,
    },
}

impl fmt::Debug for MeshServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = match &self.source {
            MeshServerCertSource::Static { cert_chain, .. } => {
                format!("Static(cert_chain_len={})", cert_chain.len())
            }
            MeshServerCertSource::SvidRotating { .. } => "SvidRotating".to_string(),
        };
        f.debug_struct("MeshServerIdentity")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("source", &source)
            .finish()
    }
}

impl MeshServerIdentity {
    pub fn cert_path(&self) -> &str {
        &self.cert_path
    }

    pub fn key_path(&self) -> &str {
        &self.key_path
    }

    /// Whether the server credential rotates live with the gateway SVID slot.
    /// Test-only: production code selects the source at construction and never
    /// needs to re-interrogate it.
    #[cfg(test)]
    pub fn is_svid_rotating(&self) -> bool {
        matches!(&self.source, MeshServerCertSource::SvidRotating { .. })
    }

    /// Build the rustls server-cert resolver for this identity. Static
    /// material resolves to one pair-validated `CertifiedKey` (the same
    /// validation `with_single_cert` performed); the SVID-backed source
    /// resolves live from the shared rotating slot.
    fn server_cert_resolver(
        &self,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<dyn rustls::server::ResolvesServerCert>, anyhow::Error> {
        match &self.source {
            MeshServerCertSource::Static { cert_chain, key } => {
                let certified = rustls::sign::CertifiedKey::from_der(
                    cert_chain.clone(),
                    key.clone_key(),
                    provider,
                )
                .map_err(|error| {
                    anyhow::anyhow!(
                        "mesh server TLS cert and key do not form a valid pair: {error}"
                    )
                })?;
                Ok(Arc::new(FixedServerCert(Arc::new(certified))))
            }
            MeshServerCertSource::SvidRotating { bundle } => Ok(Arc::new(
                SvidServerCertResolver::new(bundle.clone(), Arc::clone(provider)),
            )),
        }
    }
}

/// Trivial resolver serving one pre-validated certified key — the
/// `with_single_cert` equivalent in resolver form, so static and
/// SVID-rotating mesh server credentials share one ServerConfig build path.
#[derive(Debug)]
struct FixedServerCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedServerCert {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A certified key plus the pointer identity of the SVID-slot snapshot it was
/// built from. `key: None` marks a snapshot whose material failed to build —
/// cached so a broken rotation is warned ONCE and then fails handshakes
/// closed, instead of re-attempting (and re-warning) on every handshake.
struct SvidResolvedCert {
    source: Arc<Option<crate::identity::SvidBundle>>,
    key: Option<Arc<rustls::sign::CertifiedKey>>,
}

/// Live server-cert resolver for the gateway-SVID-backed mesh inbound
/// identity. Per handshake (hot path) it does one `ArcSwap` load plus an
/// `Arc::ptr_eq` against the cached snapshot; the `CertifiedKey` is rebuilt
/// only when the SVID source watcher or CA-backend rotation loop
/// stores a new bundle into the shared slot.
///
/// Failure semantics, fail-closed: an EMPTY slot or a snapshot whose material
/// rustls rejects resolves to `None` — the handshake fails — rather than
/// presenting a stale leaf from a previous snapshot. The previous leaf is
/// already at most one rotation old and presenting it would mask a broken
/// rotation pipeline until that leaf expires mid-traffic; failing immediately
/// makes the breakage visible while the OLD process restart would have, too.
pub struct SvidServerCertResolver {
    bundle: crate::identity::SharedSvidBundle,
    provider: Arc<CryptoProvider>,
    cached: arc_swap::ArcSwap<Option<SvidResolvedCert>>,
}

impl fmt::Debug for SvidServerCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SvidServerCertResolver").finish()
    }
}

impl SvidServerCertResolver {
    pub fn new(bundle: crate::identity::SharedSvidBundle, provider: Arc<CryptoProvider>) -> Self {
        Self {
            bundle,
            provider,
            cached: arc_swap::ArcSwap::new(Arc::new(None)),
        }
    }
}

impl SvidServerCertResolver {
    /// The certified key for the slot's CURRENT snapshot — the whole resolver
    /// behavior; `resolve()` delegates here (rustls `ClientHello` carries no
    /// information this resolver consults, and cannot be constructed in
    /// tests).
    fn resolve_current(&self) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let current = self.bundle.load_full();
        if let Some(cached) = self.cached.load().as_ref()
            && Arc::ptr_eq(&cached.source, &current)
        {
            return cached.key.clone();
        }
        // Cold path: the slot rotated (or first handshake). Rebuild and cache
        // — including the failure case, so one bad rotation warns once.
        let key = match current.as_ref() {
            Some(svid) => match certified_key_from_svid_bundle(svid, &self.provider) {
                Ok(key) => {
                    info!(
                        spiffe_id = %svid.spiffe_id,
                        "Mesh inbound server identity rotated with the gateway SVID"
                    );
                    Some(Arc::new(key))
                }
                Err(error) => {
                    warn!(
                        error = %error,
                        "Rotated gateway SVID material is unusable as the inbound \
                         server certificate; failing inbound TLS handshakes closed \
                         until the next rotation provides usable material"
                    );
                    None
                }
            },
            None => {
                warn!(
                    "Gateway SVID slot is empty; failing inbound TLS handshakes \
                     closed until SVID material is installed"
                );
                None
            }
        };
        self.cached.store(Arc::new(Some(SvidResolvedCert {
            source: current,
            key: key.clone(),
        })));
        key
    }
}

impl rustls::server::ResolvesServerCert for SvidServerCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.resolve_current()
    }
}

/// Build a rustls `CertifiedKey` from an SVID bundle's leaf-first DER chain
/// and PKCS#8 key, validating that the key matches the leaf under `provider`.
fn certified_key_from_svid_bundle(
    bundle: &crate::identity::SvidBundle,
    provider: &Arc<CryptoProvider>,
) -> Result<rustls::sign::CertifiedKey, anyhow::Error> {
    let cert_chain: Vec<CertificateDer<'static>> = bundle
        .cert_chain_der
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    if cert_chain.is_empty() {
        return Err(anyhow::anyhow!("SVID bundle carries an empty cert chain"));
    }
    let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        bundle.private_key_pkcs8_der.to_vec(),
    ));
    rustls::sign::CertifiedKey::from_der(cert_chain, key, provider).map_err(|error| {
        anyhow::anyhow!("SVID leaf and private key do not form a valid pair: {error}")
    })
}

/// Build the gateway-SVID-backed mesh server identity: the inbound listener's
/// server certificate resolves LIVE from `bundle` (the same shared slot the
/// SVID source watcher rotates), so configured SVID rotation reaches inbound
/// handshakes without a restart. Fails closed at startup when the slot's
/// current material cannot back a server certificate — a configured-but-broken
/// identity is a real fault, exactly like the static loader's semantics.
pub fn svid_rotating_mesh_server_identity(
    cert_path: &str,
    key_path: &str,
    bundle: crate::identity::SharedSvidBundle,
) -> Result<Arc<MeshServerIdentity>, anyhow::Error> {
    let snapshot = bundle.load_full();
    let svid = snapshot.as_ref().as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "gateway SVID slot holds no material to back the mesh inbound server identity"
        )
    })?;
    certified_key_from_svid_bundle(svid, &default_crypto_provider())?;
    Ok(Arc::new(MeshServerIdentity {
        cert_path: cert_path.to_string(),
        key_path: key_path.to_string(),
        source: MeshServerCertSource::SvidRotating { bundle },
    }))
}

/// The process-default rustls crypto provider (startup installs the
/// build-selected provider before any TLS work), with the same build-selected
/// base provider as the fallback for test contexts that skip install.
fn default_crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(crate::fips::base_crypto_provider()))
}

/// Borrowed client CA bundle contents paired with their display path.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientCaBundleRef<'a> {
    pub path: &'a str,
    pub pem: &'a [u8],
}

/// Load mesh server cert/key material once at startup.
pub fn load_mesh_server_identity(
    cert_path: &str,
    key_path: &str,
    cert_expiry_warning_days: u64,
) -> Result<Arc<MeshServerIdentity>, anyhow::Error> {
    // Load the certificate once and check expiry on the bytes that will be
    // served: a second read could fetch a provider source twice and check one
    // rotation generation while storing another.
    let cert_source = CertSource::parse(cert_path, MaterialKind::Cert);
    let key_source = CertSource::parse(key_path, MaterialKind::Key);
    let cert_material = load_material_blocking(&cert_source, MaterialKind::Cert)
        .map_err(|error| material_load_error("mesh server TLS cert", error))?;
    check_cert_expiry_from_pem_bytes(
        cert_material.bytes.expose_secret(),
        "mesh server TLS cert",
        &cert_material.display_source_id,
        cert_expiry_warning_days,
    )?;
    let key_material = load_material_blocking(&key_source, MaterialKind::Key)
        .map_err(|error| material_load_error("mesh server TLS private key", error))?;

    let cert_chain = parse_pem_certificate_bundle(
        cert_material.bytes.expose_secret(),
        "mesh server TLS cert",
        &cert_material.display_source_id,
    )?;
    let key = parse_pem_private_key(
        key_material.bytes.expose_secret(),
        "mesh server TLS private key",
        &key_material.display_source_id,
    )?;

    Ok(Arc::new(MeshServerIdentity {
        cert_path: cert_material.display_source_id,
        key_path: key_material.display_source_id,
        source: MeshServerCertSource::Static { cert_chain, key },
    }))
}

/// Build mesh TLS config using startup-cached server cert/key material.
#[allow(clippy::too_many_arguments)]
pub fn load_mesh_tls_config_with_identity(
    identity: &MeshServerIdentity,
    client_ca_bundle_path: Option<&str>,
    client_auth: MeshClientAuth,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    spiffe_client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    let client_ca_bundle_material = client_ca_bundle_path
        .map(|path| {
            let source = CertSource::parse(path, MaterialKind::CaBundle);
            load_material_blocking(&source, MaterialKind::CaBundle)
                .map_err(|error| material_load_error("mesh client CA bundle", error))
        })
        .transpose()?;
    let client_ca_bundle_ref =
        client_ca_bundle_material
            .as_ref()
            .map(|material| ClientCaBundleRef {
                path: material.display_source_id.as_str(),
                pem: material.bytes.expose_secret(),
            });

    load_mesh_tls_config_with_identity_and_client_ca_bytes(
        identity,
        client_ca_bundle_ref,
        client_auth,
        tls_policy,
        cert_expiry_warning_days,
        crls,
        spiffe_client_verifier,
    )
}

/// Build mesh TLS config using caller-provided client CA bytes.
///
/// PeerAuthentication live reload uses this path so the reload snapshot and
/// rustls verifier are built from the same CA bundle contents.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_mesh_tls_config_with_identity_and_client_ca_bytes(
    identity: &MeshServerIdentity,
    client_ca_bundle: Option<ClientCaBundleRef<'_>>,
    client_auth: MeshClientAuth,
    tls_policy: &TlsPolicy,
    cert_expiry_warning_days: u64,
    crls: &[CertificateRevocationListDer<'static>],
    spiffe_client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) -> Result<Arc<ServerConfig>, anyhow::Error> {
    if let Some(bundle) = client_ca_bundle {
        check_cert_expiry_from_pem_bytes(
            bundle.pem,
            "mesh client CA bundle",
            bundle.path,
            cert_expiry_warning_days,
        )?;
    }

    let builder = ServerConfig::builder_with_provider(tls_policy.crypto_provider.clone())
        .with_protocol_versions(&tls_policy.protocol_versions)
        .map_err(|e| anyhow::anyhow!("Failed to set TLS protocol versions: {}", e))?;

    let mut spiffe_verifier_installed = false;
    let mut config = match client_auth {
        MeshClientAuth::Required | MeshClientAuth::Optional => {
            // When a SPIFFE verifier is supplied (gateway SVID bundle is
            // available), use it: it validates the peer cert chain against the
            // SVID trust bundle AND the peer SAN's trust domain against
            // local/federated bundles — the actual mesh identity check Istio
            // relies on. It already encodes the STRICT-vs-PERMISSIVE
            // `peer_required` behavior. The caller builds this verifier with the
            // gateway CRLs (see `mesh_inbound_spiffe_verifier`), so inbound mesh
            // peers get the same end-entity revocation enforcement as the
            // operator-CA path below; the `crls` arg here applies only to that
            // operator-CA fallback for deployments without gateway SVID material.
            if let Some(verifier) = spiffe_client_verifier {
                // The caller's `Required` decision must be the one rustls
                // enforces. A verifier that does not request and mandate client
                // auth would let a cert-less client complete the handshake, so
                // refuse the mismatch instead of serving it (the EgressGateway
                // PERMISSIVE escalation was once lost exactly this way).
                if client_auth == MeshClientAuth::Required
                    && !(rustls::server::danger::ClientCertVerifier::offer_client_auth(
                        verifier.as_ref(),
                    ) && rustls::server::danger::ClientCertVerifier::client_auth_mandatory(
                        verifier.as_ref(),
                    ))
                {
                    return Err(anyhow::anyhow!(
                        "Mesh mTLS Required client auth was paired with a client certificate \
                         verifier that admits clients without a certificate; refusing to build \
                         a listener that would not require the client certificate"
                    ));
                }
                spiffe_verifier_installed = true;
                info!(
                    mesh_client_auth = ?client_auth,
                    "Mesh TLS configuration loaded with SPIFFE trust-domain-validating \
                     client verifier from cert: {}, key: {}",
                    crate::startup::sanitize_startup_scalar(identity.cert_path()),
                    crate::startup::sanitize_startup_scalar(identity.key_path()),
                );
                builder
                    .with_client_cert_verifier(verifier)
                    .with_cert_resolver(identity.server_cert_resolver(&tls_policy.crypto_provider)?)
            } else {
                let ca_bundle = client_ca_bundle.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Mesh mTLS {:?} mode requires readable client CA bundle bytes \
                         (FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH)",
                        client_auth
                    )
                })?;

                let client_auth_roots = root_cert_store_from_pem_bundle(
                    ca_bundle.pem,
                    "mesh client CA bundle",
                    ca_bundle.path,
                )?;

                let mut verifier_builder =
                    rustls::server::WebPkiClientVerifier::builder_with_provider(
                        Arc::new(client_auth_roots),
                        tls_policy.crypto_provider.clone(),
                    );

                if client_auth == MeshClientAuth::Optional {
                    verifier_builder = verifier_builder.allow_unauthenticated();
                }

                verifier_builder = crl_policy::apply_client_crl_policy(verifier_builder, crls);

                let verifier = verifier_builder.build().map_err(|e| {
                    anyhow::anyhow!("Failed to build mesh client certificate verifier: {}", e)
                })?;

                info!(
                    mesh_client_auth = ?client_auth,
                    "Mesh TLS configuration loaded with {:?} client auth from cert: {}, key: {}, client CA: {}",
                    client_auth,
                    crate::startup::sanitize_startup_scalar(identity.cert_path()),
                    crate::startup::sanitize_startup_scalar(identity.key_path()),
                    crate::startup::sanitize_startup_scalar(ca_bundle.path),
                );

                builder
                    .with_client_cert_verifier(verifier)
                    .with_cert_resolver(identity.server_cert_resolver(&tls_policy.crypto_provider)?)
            }
        }
        MeshClientAuth::None => {
            info!(
                "Mesh TLS configuration loaded without client auth from cert: {}, key: {}",
                crate::startup::sanitize_startup_scalar(identity.cert_path()),
                crate::startup::sanitize_startup_scalar(identity.key_path()),
            );
            builder
                .with_no_client_auth()
                .with_cert_resolver(identity.server_cert_resolver(&tls_policy.crypto_provider)?)
        }
    };

    config.ignore_client_order = tls_policy.prefer_server_cipher_order;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    match crate::fips::ticketer() {
        Ok(ticketer) => {
            config.ticketer = ticketer;
        }
        Err(e) => {
            warn!("Failed to create mesh TLS session ticket rotator: {}", e);
        }
    }
    config.session_storage =
        rustls::server::ServerSessionMemoryCache::new(tls_policy.session_cache_size);
    config.max_early_data_size = 0;

    // Resumption skips the client-certificate verifier (issue #6538). Disable
    // it whenever a later handshake must reach that verifier:
    // - the SPIFFE verifier reads the enforced CRL records and the peer trust
    //   bundles live on every handshake (issue #5574), so a published
    //   revocation or trust withdrawal must apply to the peer's next
    //   handshake, not only to its next full one;
    // - the operator-CA verifier enforces a nonempty CRL set, whose
    //   `nextUpdate` check runs only on a full handshake.
    let operator_ca_crls_enforced = client_auth != MeshClientAuth::None && !crls.is_empty();
    if spiffe_verifier_installed || operator_ca_crls_enforced {
        disable_server_session_resumption(&mut config);
    }

    Ok(Arc::new(config))
}

/// Enable kTLS session-secret extraction on a `ServerConfig` returned by
/// [`load_tls_config_with_client_auth`].
///
/// Rustls refuses to hand out session secrets via `dangerous_extract_secrets()`
/// unless `ServerConfig::enable_secret_extraction` is set to `true`. Rustls
/// leaves this off by default because extracting secrets into userspace is a
/// potential exfiltration footgun; it must ONLY be enabled on ServerConfigs
/// used by the proxy frontend (never admin), and only when operator has
/// explicitly opted into kTLS via `FERRUM_KTLS_ENABLED`.
///
/// Must be called immediately after `load_tls_config_with_client_auth` while
/// the `Arc` has a single owner (ref count = 1).
pub fn enable_secret_extraction_for_ktls(config: &mut Arc<ServerConfig>) {
    if let Some(cfg) = Arc::get_mut(config) {
        cfg.enable_secret_extraction = true;
    } else {
        tracing::warn!(
            "Could not enable kTLS secret extraction: Arc<ServerConfig> has multiple owners"
        );
    }
}

/// Enable TLS 1.3 0-RTT early data on a `ServerConfig` returned by
/// [`load_tls_config_with_client_auth`].
///
/// NOTE: HTTPS/H2 paths currently cannot reliably recover per-request 0-RTT
/// state from tokio-rustls after accept. Until that signal is available, we
/// keep rustls 0-RTT disabled on the TCP/TLS frontend so method allowlists
/// cannot be bypassed by direct clients — the policy's finite
/// `early_data_max_size` is therefore not applied here either. Native HTTP/3
/// 0-RTT remains supported through quinn's `into_0rtt()` path, where a non-zero
/// policy value is mapped to `u32::MAX` on non-mTLS listeners (the only enabled
/// size QUIC/rustls accept) and to `0` on mTLS listeners.
pub fn enable_early_data(_config: &mut Arc<ServerConfig>, tls_policy: &TlsPolicy) {
    if tls_policy.early_data_max_size > 0 {
        tracing::warn!(
            "Ignoring HTTPS 0-RTT enablement: per-request early-data state is unavailable on tokio-rustls; keeping TLS early data disabled on the HTTPS frontend"
        );
    }
}

/// Configure outbound resumption for the CRLs actually enforced by the verifier.
///
/// Resumed TLS 1.2/1.3 handshakes skip certificate reverification, so a ticket
/// could outlive a CRL's `nextUpdate`. Disable resumption for a nonempty enforced
/// set; each new connection must reach the verifier's expiration check. This
/// also costs full handshakes for uncovered issuers sharing the config, whose
/// chains are unknown until the handshake. Established connections are intact.
///
/// Pass an empty slice when verification is disabled. Without enforced CRLs,
/// retain `FERRUM_TLS_SESSION_CACHE_SIZE` (4096 when no policy is set).
pub fn apply_client_session_resumption(
    config: &mut rustls::ClientConfig,
    tls_policy: Option<&TlsPolicy>,
    enforced_crls: &[CertificateRevocationListDer<'static>],
) {
    if !enforced_crls.is_empty() {
        apply_crl_enforced_client_resumption(config, enforced_crls);
        return;
    }
    let cache_size = tls_policy.map(|p| p.session_cache_size).unwrap_or(4096);
    config.resumption = rustls::client::Resumption::in_memory_sessions(cache_size);
}

/// Disable outbound resumption when the verifier enforces a nonempty CRL set.
///
/// The one resumption policy every cached CRL-enforcing `ClientConfig` shares
/// (backend builder, health probes, rustls logging sinks, LDAP, SMTP). With no
/// enforced CRLs, the config's existing resumption setting is left untouched.
/// Pass an empty slice when verification is disabled.
pub fn apply_crl_enforced_client_resumption(
    config: &mut rustls::ClientConfig,
    enforced_crls: &[CertificateRevocationListDer<'static>],
) {
    if !enforced_crls.is_empty() {
        config.resumption = rustls::client::Resumption::disabled();
    }
}

/// A ticketer that never issues a ticket and never decrypts one.
///
/// rustls keeps its own equivalent private. Setting `send_tls13_tickets` to 0
/// alone does not stop TLS 1.2 (RFC 5077) tickets: a TLS 1.2 client that
/// offers the SessionTicket extension still receives one from an enabled
/// ticketer and can resume with it.
#[derive(Debug)]
struct NoSessionTickets;

impl rustls::server::ProducesTickets for NoSessionTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Disable every inbound session-resumption mechanism on `config`.
///
/// A resumed TLS 1.2 or TLS 1.3 handshake restores the client certificate
/// chain from the session and never calls the client-certificate verifier.
/// This turns off all three ways a client could skip it: TLS 1.3 tickets
/// (stateless or stateful), TLS 1.2 RFC 5077 tickets, and the TLS 1.2
/// session-ID cache. Established connections are unaffected.
pub fn disable_server_session_resumption(config: &mut ServerConfig) {
    config.send_tls13_tickets = 0;
    config.ticketer = Arc::new(NoSessionTickets);
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
}

/// Inbound twin of [`apply_crl_enforced_client_resumption`] (issue #6538).
///
/// When the installed client-certificate verifier enforces a nonempty CRL
/// set, every new connection must reach the verifier, whose
/// `enforce_revocation_expiration()` check refuses a chain once its
/// authoritative CRL passes `nextUpdate`. A resumed session skips that check,
/// so a client admitted before `nextUpdate` could otherwise keep reconnecting
/// afterwards. This holds whether or not frontend live reload is enabled.
/// Pass an empty slice when no verifier is installed or no CRL is enforced;
/// the config's existing resumption settings are then left untouched.
pub fn apply_crl_enforced_server_resumption(
    config: &mut ServerConfig,
    enforced_crls: &[CertificateRevocationListDer<'static>],
) {
    if !enforced_crls.is_empty() {
        disable_server_session_resumption(config);
    }
}

/// Validate that the backend TLS policy can be converted into a QUIC-capable
/// rustls client config for HTTP/3 backends.
pub fn validate_backend_tls_policy_for_quic(policy: &TlsPolicy) -> Result<(), anyhow::Error> {
    if !policy
        .protocol_versions
        .iter()
        .any(|version| std::ptr::eq(*version, &rustls::version::TLS13))
    {
        return Err(anyhow::anyhow!("QUIC requires TLS 1.3 support"));
    }

    if !policy.crypto_provider.cipher_suites.iter().any(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        )
    }) {
        return Err(anyhow::anyhow!(
            "QUIC requires at least one TLS 1.3 cipher suite"
        ));
    }

    let config = backend_client_config_builder(Some(policy))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();

    quinn::crypto::rustls::QuicClientConfig::try_from(config)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("Failed to create QUIC client config: {}", e))
}

/// Build a rustls `ClientConfig` builder for backend/outbound connections
/// using the TLS policy's cipher suites, key exchange groups, and protocol versions.
///
/// This ensures outbound connections enforce the same TLS settings (cipher suites,
/// min/max protocol versions, key exchange groups) as inbound listeners.
///
/// With no `TlsPolicy` this is rustls's `ClientConfig` builder with the provider
/// named explicitly: the seam's provider and rustls's safe default protocol
/// versions. Ferrum-owned clients that take the build defaults (log sinks,
/// health probes) call it that way instead of the provider-less builder, which
/// reads rustls's process-default provider and, when none is installed, the one
/// its crate features name. The ordinary build links both of rustls's
/// providers (see `fips::aead_backend`), so that fallback is ambiguous there
/// and the provider-less call panics. Naming the provider keeps these
/// constructors independent of process-global state; it is the same provider
/// bootstrap installs as the process default.
pub fn backend_client_config_builder(
    tls_policy: Option<&TlsPolicy>,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, anyhow::Error> {
    match tls_policy {
        Some(policy) => rustls::ClientConfig::builder_with_provider(policy.crypto_provider.clone())
            .with_protocol_versions(&policy.protocol_versions)
            .map_err(|e| anyhow::anyhow!("Failed to set TLS protocol versions for backend: {}", e)),
        None => {
            // Use the build-selected provider explicitly so this works even
            // when no global CryptoProvider is installed (e.g., in unit tests).
            let provider = Arc::new(crate::fips::base_crypto_provider());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow::anyhow!("Failed to set default TLS protocol versions: {}", e))
        }
    }
}

/// Build a `WebPkiServerVerifier` with optional CRL checking.
///
/// When CRLs are provided, the verifier rejects certificates that appear in any CRL.
/// Applies the shared [`crl_policy`]: full-chain revocation, enforced CRL
/// validity windows, and retained tolerance for certificates not covered by any
/// configured CRL (e.g. public-CA chains with no matching CRL).
pub fn build_server_verifier_with_crls(
    root_store: rustls::RootCertStore,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<rustls::client::WebPkiServerVerifier>, anyhow::Error> {
    // Use the build-selected provider explicitly so this works even when no
    // global CryptoProvider is installed (e.g., in unit/integration tests).
    let provider = Arc::new(crate::fips::base_crypto_provider());
    let builder =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider);
    crl_policy::apply_server_crl_policy(builder, crls)
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to build server certificate verifier: {}", e))
}

/// A certificate verifier that accepts any server certificate.
///
/// Used when `backend_tls_verify_server_cert: false` or `FERRUM_TLS_NO_VERIFY=true`.
/// Shared across WebSocket, TCP, gRPC, and HTTP/2 proxy paths to avoid duplication.
#[derive(Debug)]
pub struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // rustls asks on every ClientHello. The base provider is fixed at
        // compile time, so resolve its schemes once instead of building a
        // provider (and its suite and group `Vec`s) per handshake.
        static SCHEMES: std::sync::LazyLock<Vec<rustls::SignatureScheme>> =
            std::sync::LazyLock::new(|| {
                crate::fips::base_crypto_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            });
        SCHEMES.clone()
    }
}

/// Build a client certificate verifier from a CA bundle file.
/// Used by the HTTP/3 listener to carry forward mTLS from the main TLS config.
///
/// When `crls` is non-empty, CRL revocation checking is enabled with the shared
/// policy in [`crl_policy`], the same one used by H1/H2 frontend mTLS, the mesh
/// operator-CA path, backend server verification, SPIFFE, and DTLS.
pub fn build_client_cert_verifier(
    ca_bundle_path: &str,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, anyhow::Error> {
    build_client_cert_verifier_candidate(ca_bundle_path, crls).map(|accepted| accepted.verifier)
}

/// One coherently loaded client-certificate verifier and the semantic identity
/// of the exact bytes it was built from (issue #3857).
///
/// The client-CA source is read **once** and both the verifier and the identity
/// come out of that single read, together with the CRL list handed in. A caller
/// that installs the verifier may therefore publish the identity without ever
/// describing material it is not enforcing.
pub struct ClientCertVerifierCandidate {
    /// The verifier to install.
    pub verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    /// Semantic identity of the same anchors and CRLs.
    pub material: client_trust::ClientTrustMaterial,
    /// Whether the verifier enforces a nonempty CRL set (issue #6538).
    pub crls_enforced: bool,
}

/// [`build_client_cert_verifier`] that also returns the trust identity of the
/// exact material the verifier was compiled from.
pub fn build_client_cert_verifier_candidate(
    ca_bundle_path: &str,
    crls: &[CertificateRevocationListDer<'static>],
) -> Result<ClientCertVerifierCandidate, anyhow::Error> {
    let ca_source = CertSource::parse(ca_bundle_path, MaterialKind::CaBundle);
    let ca_material = load_material_blocking(&ca_source, MaterialKind::CaBundle)
        .map_err(|error| material_load_error("client CA bundle", error))?;
    let client_auth_roots = root_cert_store_from_pem_bundle(
        ca_material.bytes.expose_secret(),
        "client CA bundle",
        &ca_material.display_source_id,
    )?;
    // Summarized from the same bytes the roots were parsed from, before the
    // buffer is dropped — not from a second read of the source.
    let material = client_trust::ClientTrustMaterial::from_parts(
        Some(ca_material.bytes.expose_secret()),
        crls,
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;

    let mut verifier_builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_auth_roots),
        Arc::new(crate::fips::base_crypto_provider()),
    );
    verifier_builder = crl_policy::apply_client_crl_policy(verifier_builder, crls);
    if !crls.is_empty() {
        info!(
            "HTTP/3 client certificate CRL checking enabled ({} CRL(s))",
            crls.len()
        );
    }

    let verifier = verifier_builder
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to build client certificate verifier: {}", e))?;
    Ok(ClientCertVerifierCandidate {
        verifier,
        material,
        crls_enforced: !crls.is_empty(),
    })
}

/// Check X.509 certificate expiration for a PEM certificate file.
///
/// - Returns `Err` if any certificate in the file is expired (notAfter < now)
///   or not yet valid (notBefore > now).
/// - Logs a warning if any certificate expires within `warning_days`.
/// - `label` is used in log/error messages to identify the cert surface
///   (e.g. "frontend TLS cert", "backend_tls_client_cert_path").
pub fn check_cert_expiry(
    pem_source: &str,
    label: &str,
    warning_days: u64,
) -> Result<(), anyhow::Error> {
    check_cert_expiry_for_kind(pem_source, MaterialKind::Cert, label, warning_days)
}

/// Check expiry for a certificate-bearing source using the material kind
/// declared by its owning field. In particular, CA sources must resolve with
/// `MaterialKind::CaBundle` so fragmentless managed CA references stay typed.
pub fn check_cert_expiry_for_kind(
    pem_source: &str,
    kind: MaterialKind,
    label: &str,
    warning_days: u64,
) -> Result<(), anyhow::Error> {
    let source = CertSource::parse(pem_source, kind);
    let material =
        load_material_blocking(&source, kind).map_err(|error| material_load_error(label, error))?;
    check_cert_expiry_from_pem_bytes(
        material.bytes.expose_secret(),
        label,
        &material.display_source_id,
        warning_days,
    )
}

pub(crate) fn check_cert_expiry_from_pem_bytes(
    pem_data: &[u8],
    label: &str,
    display_path: &str,
    warning_days: u64,
) -> Result<(), anyhow::Error> {
    let der_certs = parse_pem_certificate_bundle(pem_data, label, display_path)?;
    check_cert_chain_expiry(&der_certs, label, display_path, warning_days)
}

/// [`check_cert_expiry_from_pem_bytes`] for a chain that is already parsed to
/// DER — for example one this process accepted earlier and still holds.
pub(crate) fn check_cert_chain_expiry(
    der_certs: &[CertificateDer<'_>],
    label: &str,
    display_path: &str,
    warning_days: u64,
) -> Result<(), anyhow::Error> {
    let label = material_diagnostic_label(label);

    for (i, der) in der_certs.iter().enumerate() {
        let (_, cert) = X509Certificate::from_der(der.as_ref()).map_err(|_error| {
            anyhow::anyhow!(
                "{}: certificate record #{} in {:?} failed X.509 validation",
                label,
                i + 1,
                display_path
            )
        })?;

        let validity = cert.validity();

        // is_valid() checks both notBefore and notAfter against the current time
        if !validity.is_valid() {
            // Determine which end of the validity window we're outside
            let now_ts = ASN1Time::now().timestamp();
            let not_before_ts = validity.not_before.timestamp();

            if now_ts < not_before_ts {
                return Err(anyhow::anyhow!(
                    "{}: certificate record #{} in {:?} is not yet valid",
                    label,
                    i + 1,
                    display_path
                ));
            } else {
                return Err(anyhow::anyhow!(
                    "{}: certificate record #{} in {:?} has expired",
                    label,
                    i + 1,
                    display_path
                ));
            }
        }

        // Check near-expiry warning using UNIX timestamps to avoid time crate dependency
        if warning_days > 0 {
            let now_ts = ASN1Time::now().timestamp();
            let not_after_ts = validity.not_after.timestamp();
            let remaining_secs = not_after_ts - now_ts;
            let remaining_days = remaining_secs / 86400;
            if remaining_days < warning_days as i64 {
                warn!(
                    "{}: certificate record #{} in {} expires in {} days",
                    crate::startup::sanitize_startup_cause(&label, &[]),
                    i + 1,
                    crate::startup::sanitize_startup_scalar(display_path),
                    remaining_days
                );
            }
        }
    }

    Ok(())
}

/// Check certificate expiration for a PEM file, returning a `String` error
/// suitable for field validation (used by per-proxy backend TLS validation).
pub fn check_cert_expiry_for_validation(
    pem_path: &str,
    kind: MaterialKind,
    field_name: &str,
    warning_days: u64,
) -> Result<(), String> {
    let source = CertSource::parse(pem_path, kind);
    match load_material_blocking(&source, kind) {
        Ok(material) => check_cert_expiry_from_pem_bytes(
            material.bytes.expose_secret(),
            field_name,
            &material.display_source_id,
            warning_days,
        )
        .map_err(|e| e.to_string()),
        Err(crate::tls::source::MaterialError::UnsupportedScheme { .. }) => Ok(()),
        Err(error) => Err(material_load_error(field_name, error).to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mint a self-signed leaf + key as SVID-bundle material for resolver
    /// tests (chain + key are all the server credential consumes).
    fn test_svid_bundle(cn: &str) -> crate::identity::SvidBundle {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key_pair = rcgen::KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("self-signed leaf");
        let trust_domain =
            crate::identity::spiffe::TrustDomain::new("cluster.local").expect("trust domain");
        crate::identity::SvidBundle {
            spiffe_id: crate::identity::SpiffeId::from_parts(&trust_domain, "ns/test/sa/test")
                .expect("spiffe id"),
            cert_chain_der: vec![cert.der().as_ref().to_vec()],
            private_key_pkcs8_der: key_pair.serialize_der().into(),
            trust_bundles: crate::identity::TrustBundleSet::local_only(
                crate::identity::TrustBundle {
                    trust_domain,
                    x509_authorities: vec![],
                    jwt_authorities: vec![],
                    refresh_hint_seconds: None,
                },
            ),
        }
    }

    fn svid_slot(bundle: Option<crate::identity::SvidBundle>) -> crate::identity::SharedSvidBundle {
        Arc::new(arc_swap::ArcSwap::new(Arc::new(bundle)))
    }

    fn ring_provider() -> Arc<CryptoProvider> {
        Arc::new(crate::fips::base_crypto_provider())
    }

    /// The resolver serves the slot's CURRENT leaf and follows a rotation:
    /// storing a new bundle swaps the served certificate without any rebuild
    /// of the ServerConfig.
    #[test]
    fn svid_server_cert_resolver_serves_and_rotates_with_the_slot() {
        let bundle_a = test_svid_bundle("leaf-a");
        let leaf_a = bundle_a.cert_chain_der[0].clone();
        let slot = svid_slot(Some(bundle_a));
        let resolver = SvidServerCertResolver::new(slot.clone(), ring_provider());

        let served = resolver.resolve_current().expect("leaf A resolves");
        assert_eq!(served.cert[0].as_ref(), leaf_a.as_slice());
        // Cached fast path returns the same key for an unchanged slot.
        let again = resolver.resolve_current().expect("cached leaf resolves");
        assert!(
            Arc::ptr_eq(&served, &again),
            "unchanged slot must hit the cache"
        );

        let bundle_b = test_svid_bundle("leaf-b");
        let leaf_b = bundle_b.cert_chain_der[0].clone();
        slot.store(Arc::new(Some(bundle_b)));
        let rotated = resolver.resolve_current().expect("leaf B resolves");
        assert_eq!(
            rotated.cert[0].as_ref(),
            leaf_b.as_slice(),
            "a slot rotation must swap the served leaf without a restart"
        );
    }

    /// Fail-closed semantics: an empty slot and a rotated-in snapshot whose
    /// material rustls rejects both resolve to `None` (handshakes fail) —
    /// never a stale leaf from a previous snapshot.
    #[test]
    fn svid_server_cert_resolver_fails_closed_on_empty_or_unusable_material() {
        let slot = svid_slot(None);
        let resolver = SvidServerCertResolver::new(slot.clone(), ring_provider());
        assert!(
            resolver.resolve_current().is_none(),
            "an empty slot must fail the handshake closed"
        );

        let good = test_svid_bundle("good");
        slot.store(Arc::new(Some(good)));
        assert!(
            resolver.resolve_current().is_some(),
            "good material resolves"
        );

        let mut broken = test_svid_bundle("broken");
        broken.private_key_pkcs8_der = vec![0u8; 8].into();
        slot.store(Arc::new(Some(broken)));
        assert!(
            resolver.resolve_current().is_none(),
            "unusable rotated material must fail closed, not serve the previous leaf"
        );
        assert!(
            resolver.resolve_current().is_none(),
            "the poisoned snapshot stays cached (no per-handshake rebuild/warn)"
        );
    }

    /// The SVID-rotating identity constructor validates the slot's CURRENT
    /// material at startup (fail closed on empty/broken).
    #[test]
    fn svid_rotating_identity_validates_startup_material() {
        assert!(
            svid_rotating_mesh_server_identity("c", "k", svid_slot(None)).is_err(),
            "an empty slot must refuse to back the inbound identity"
        );
        let identity =
            svid_rotating_mesh_server_identity("c", "k", svid_slot(Some(test_svid_bundle("ok"))))
                .expect("valid slot material backs the identity");
        assert!(identity.is_svid_rotating());
    }

    fn new_test_server_config() -> rustls::ServerConfig {
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate key");
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self-sign cert");

        let cert_pem = cert.pem();
        let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .filter_map(Result::ok)
            .collect();
        let key_pem = key_pair.serialize_pem();
        let private_key =
            PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("read private key");

        rustls::ServerConfig::builder_with_provider(Arc::new(crate::fips::base_crypto_provider()))
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, private_key)
            .expect("server cert")
    }

    #[tokio::test]
    async fn accept_with_optional_timeout_times_out_idle_peer() {
        use tokio::io::AsyncWriteExt;

        let acceptor = TlsAcceptor::from(Arc::new(new_test_server_config()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");

        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect to listener");
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let _ = stream.shutdown().await;
        });

        let (stream, peer) = listener.accept().await.expect("accept TCP");
        let err = accept_with_optional_timeout(&acceptor, stream, 1, &peer, false)
            .await
            .expect_err("idle peer should hit TLS handshake timeout");

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        client.await.expect("client task");
    }

    #[test]
    fn validate_backend_tls_policy_for_quic_accepts_tls13_defaults() {
        let policy = TlsPolicy {
            protocol_versions: vec![&rustls::version::TLS13],
            crypto_provider: Arc::new(crate::fips::base_crypto_provider()),
            prefer_server_cipher_order: false,
            session_cache_size: 4096,
            early_data_max_size: 0,
        };

        validate_backend_tls_policy_for_quic(&policy)
            .expect("TLS 1.3 defaults should support QUIC");
    }

    #[test]
    fn validate_backend_tls_policy_for_quic_rejects_tls12_only_policy() {
        let policy = TlsPolicy {
            protocol_versions: vec![&rustls::version::TLS12],
            crypto_provider: Arc::new(crate::fips::base_crypto_provider()),
            prefer_server_cipher_order: false,
            session_cache_size: 4096,
            early_data_max_size: 0,
        };

        let err = validate_backend_tls_policy_for_quic(&policy).unwrap_err();
        assert!(err.to_string().contains("QUIC"));
    }

    #[test]
    fn validate_backend_tls_policy_for_quic_rejects_tls12_only_cipher_suites() {
        let base_provider = crate::fips::base_crypto_provider();
        let provider = rustls::crypto::CryptoProvider {
            cipher_suites: vec![
                lookup_cipher_suite(
                    &base_provider,
                    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                )
                .expect("provider implements ECDHE-RSA-AES256-GCM-SHA384"),
            ],
            kx_groups: base_provider.kx_groups,
            ..base_provider
        };
        let policy = TlsPolicy {
            protocol_versions: vec![&rustls::version::TLS13],
            crypto_provider: Arc::new(provider),
            prefer_server_cipher_order: false,
            session_cache_size: 4096,
            early_data_max_size: 0,
        };

        let err = validate_backend_tls_policy_for_quic(&policy).unwrap_err();
        assert!(err.to_string().contains("TLS 1.3 cipher suite"));
    }
}
