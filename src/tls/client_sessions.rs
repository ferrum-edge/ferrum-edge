//! Outbound TLS client configs whose session reuse is bounded by the server's
//! certificate chain.
//!
//! A resumed TLS 1.2 or TLS 1.3 handshake carries no certificate: rustls
//! restores the server chain from the stored session and does not call the
//! server verifier. The validity period of that chain is therefore checked
//! only by full handshakes, and because a resumed connection can store fresh
//! tickets, one full handshake could be extended for as long as the client
//! keeps reconnecting.
//!
//! rustls exposes neither the chain of a stored session nor the connection a
//! session came from, so the bound is kept beside the store instead of inside
//! each session:
//!
//! - [`ExpiryRecordingVerifier`] wraps the config's server verifier. Every time
//!   the inner verifier accepts a chain, it records when that chain expires
//!   under the server name.
//! - [`ChainBoundSessionStore`] stores sessions in rustls's own in-memory cache
//!   and hands one out only while the expiration recorded for its server name
//!   has not passed. A name with no recorded expiration gets a full handshake.
//!
//! The recorded expiration is the earliest one over every chain accepted for
//! the name during the life of the config, and it never moves later. A
//! connection opened with an older chain can still deliver a ticket after a
//! newer chain was accepted, and that ticket cannot be told apart from one that
//! belongs to the newer chain. Once the earliest chain has expired, the name
//! uses full handshakes until the config is rebuilt.
//!
//! [`OutboundClientConfigBuilder`] is the only way first-party code builds an
//! outbound `rustls::ClientConfig`, so every config states whether its server is
//! verified and gets the matching policy. A unit test enforces that. A config
//! that a library built goes through [`without_session_reuse`] instead.

use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, ResolvesClientCert, Resumption,
    Tls12ClientSessionValue, Tls13ClientSessionValue, WantsClientCert,
    verify_server_cert_signed_by_trust_anchor,
};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::ParsedCertificate;
use rustls::time_provider::{DefaultTimeProvider, TimeProvider};
use rustls::{
    ClientConfig, ConfigBuilder, DigitallySignedStruct, DistinguishedName, NamedGroup,
    RootCertStore, SignatureScheme, SupportedProtocolVersion, WantsVerifier,
};
use x509_parser::prelude::{FromDer, X509Certificate};

/// Sessions kept by a client that talks to a few servers: log sinks, LDAP,
/// SMTP, and plugin HTTP. This is rustls's own default.
pub const AUXILIARY_SESSION_CACHE_SIZE: usize = 256;

/// Sessions kept by a backend or health-probe client when no TLS policy names a
/// size. Equal to the `FERRUM_TLS_SESSION_CACHE_SIZE` default.
pub const DEFAULT_BACKEND_SESSION_CACHE_SIZE: usize = 4096;

/// Server names one config records a chain expiration for.
///
/// Entries are never evicted, because a forgotten expiration could not be told
/// apart from a later one. A name past the limit is not recorded, so it always
/// uses full handshakes.
const MAX_RECORDED_SERVER_NAMES: usize = 65_536;

/// Whether a client that verifies its server may resume sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionReuse {
    /// Resume until the certificate chain accepted for the server expires.
    UntilChainExpires,
    /// Never resume. Required when the verifier checks anything besides the
    /// chain that can change after the handshake: CRLs (`nextUpdate`, a live
    /// CRL list) or a live trust bundle.
    Never,
}

impl SessionReuse {
    /// The policy for a verifier that enforces `crls`.
    ///
    /// A nonempty CRL set disables resumption, so each new connection reaches
    /// the verifier's revocation and `nextUpdate` checks. This also costs full
    /// handshakes for uncovered issuers sharing the config, whose chains are
    /// unknown until the handshake. Established connections are unaffected.
    pub fn for_crls(crls: &[CertificateRevocationListDer<'_>]) -> Self {
        Self::for_revocation(!crls.is_empty())
    }

    /// The policy for a verifier that does or does not enforce revocation.
    pub fn for_revocation(enforced: bool) -> Self {
        if enforced {
            Self::Never
        } else {
            Self::UntilChainExpires
        }
    }
}

/// Builds outbound `rustls::ClientConfig`s with their session policy attached.
///
/// It mirrors rustls's builder steps, except that choosing a verifier also
/// chooses how sessions may be reused.
pub struct OutboundClientConfigBuilder {
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    session_cache_size: usize,
    time_provider: Arc<dyn TimeProvider>,
}

impl OutboundClientConfigBuilder {
    /// Start a config that offers `versions` with `provider`.
    pub fn new(
        provider: Arc<CryptoProvider>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            builder: ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)?,
            session_cache_size: AUXILIARY_SESSION_CACHE_SIZE,
            time_provider: Arc::new(DefaultTimeProvider),
        })
    }

    /// Keep up to `size` sessions instead of [`AUXILIARY_SESSION_CACHE_SIZE`].
    pub fn with_session_cache_size(mut self, size: usize) -> Self {
        self.session_cache_size = size;
        self
    }

    /// Read the time from `time_provider`, both for certificate verification
    /// and for the session bound.
    pub fn with_time_provider(mut self, time_provider: Arc<dyn TimeProvider>) -> Self {
        self.time_provider = time_provider;
        self
    }

    /// Verify the server with `verifier`, reusing sessions as `reuse` allows.
    pub fn with_server_verifier(
        self,
        verifier: Arc<dyn ServerCertVerifier>,
        reuse: SessionReuse,
    ) -> OutboundClientIdentityBuilder {
        match reuse {
            SessionReuse::Never => self.finish_verifier(verifier, Resumption::disabled()),
            SessionReuse::UntilChainExpires => {
                let expirations = Arc::new(ChainExpirations::new(Arc::clone(&self.time_provider)));
                let store = ChainBoundSessionStore {
                    sessions: ClientSessionMemoryCache::new(self.session_cache_size),
                    expirations: Arc::clone(&expirations),
                };
                let verifier = ExpiryRecordingVerifier {
                    inner: verifier,
                    expirations,
                };
                self.finish_verifier(Arc::new(verifier), Resumption::store(Arc::new(store)))
            }
        }
    }

    /// Accept any server certificate (explicit operator opt-out).
    ///
    /// Nothing about the certificate is checked by a full handshake either, so
    /// sessions stay reusable for as long as the server honors them.
    pub fn without_server_verification(self) -> OutboundClientIdentityBuilder {
        let resumption = Resumption::in_memory_sessions(self.session_cache_size);
        self.finish_verifier(Arc::new(crate::tls::NoVerifier), resumption)
    }

    /// A config with no trust anchor at all: it can complete no handshake.
    ///
    /// Used where a client must exist but its trust material could not be
    /// loaded.
    pub fn trusting_no_server(self) -> ClientConfig {
        let mut config = self
            .builder
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config
    }

    fn finish_verifier(
        self,
        verifier: Arc<dyn ServerCertVerifier>,
        resumption: Resumption,
    ) -> OutboundClientIdentityBuilder {
        OutboundClientIdentityBuilder {
            builder: self
                .builder
                .dangerous()
                .with_custom_certificate_verifier(verifier),
            resumption,
            time_provider: self.time_provider,
        }
    }
}

/// [`OutboundClientConfigBuilder`] once the server verifier and the session
/// policy are chosen: only the client identity is left.
pub struct OutboundClientIdentityBuilder {
    builder: ConfigBuilder<ClientConfig, WantsClientCert>,
    resumption: Resumption,
    time_provider: Arc<dyn TimeProvider>,
}

impl OutboundClientIdentityBuilder {
    /// Present no client certificate.
    pub fn with_no_client_auth(self) -> ClientConfig {
        let config = self.builder.with_no_client_auth();
        finish_config(config, self.resumption, self.time_provider)
    }

    /// Present `cert_chain` with its private key.
    pub fn with_client_auth_cert(
        self,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<ClientConfig, rustls::Error> {
        let config = self.builder.with_client_auth_cert(cert_chain, key)?;
        Ok(finish_config(config, self.resumption, self.time_provider))
    }

    /// Present whatever certificate `resolver` selects.
    pub fn with_client_cert_resolver(self, resolver: Arc<dyn ResolvesClientCert>) -> ClientConfig {
        let config = self.builder.with_client_cert_resolver(resolver);
        finish_config(config, self.resumption, self.time_provider)
    }
}

/// Turn off session reuse in a config that a library built.
///
/// The library's verifier is already inside the config, so the chains it
/// accepts cannot be recorded and reuse cannot be bounded by them.
pub fn without_session_reuse(mut config: ClientConfig) -> ClientConfig {
    config.resumption = Resumption::disabled();
    config
}

fn finish_config(
    mut config: ClientConfig,
    resumption: Resumption,
    time_provider: Arc<dyn TimeProvider>,
) -> ClientConfig {
    config.resumption = resumption;
    config.time_provider = time_provider;
    config
}

/// When the chains accepted for each server name expire.
#[derive(Debug)]
struct ChainExpirations {
    /// Hashes server names into the keys of `earliest`, so a lookup allocates
    /// nothing. Two names that collide share the earlier expiration, which only
    /// ends reuse sooner.
    hasher: RandomState,
    /// Server-name hash to the earliest `notAfter`, in Unix seconds.
    earliest: DashMap<u64, u64>,
    /// Entries in `earliest`, kept here because `DashMap::len` visits every
    /// shard.
    recorded_names: AtomicUsize,
    limit_reported: AtomicBool,
    time_provider: Arc<dyn TimeProvider>,
}

impl ChainExpirations {
    fn new(time_provider: Arc<dyn TimeProvider>) -> Self {
        Self {
            hasher: RandomState::new(),
            earliest: DashMap::with_shard_amount(crate::util::sharding::pool_shard_amount(0)),
            recorded_names: AtomicUsize::new(0),
            limit_reported: AtomicBool::new(false),
            time_provider,
        }
    }

    /// Record that a chain expiring at `not_after` was accepted for
    /// `server_name`. An earlier recorded expiration is kept.
    fn record(&self, server_name: &ServerName<'_>, not_after: u64) {
        let key = self.hasher.hash_one(server_name);
        // The usual full handshake sees the chain it saw before: a shared shard
        // lock is enough.
        let recorded = self.earliest.get(&key).map(|earliest| *earliest);
        if recorded.is_some_and(|earliest| earliest <= not_after) {
            return;
        }
        match self.earliest.entry(key) {
            Entry::Occupied(mut entry) => {
                let earliest = (*entry.get()).min(not_after);
                entry.insert(earliest);
            }
            Entry::Vacant(entry) => {
                if self.recorded_names.fetch_add(1, Ordering::Relaxed) < MAX_RECORDED_SERVER_NAMES {
                    entry.insert(not_after);
                    return;
                }
                self.recorded_names.fetch_sub(1, Ordering::Relaxed);
                if !self.limit_reported.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        limit = MAX_RECORDED_SERVER_NAMES,
                        "An outbound TLS client reached its limit of server names with reusable \
                         sessions; further names use full handshakes"
                    );
                }
            }
        }
    }

    /// Whether a session for `server_name` may be used now. `false` when no
    /// chain was recorded for the name or the time is unknown.
    fn allows_reuse(&self, server_name: &ServerName<'_>) -> bool {
        let key = self.hasher.hash_one(server_name);
        let Some(not_after) = self.earliest.get(&key).map(|earliest| *earliest) else {
            return false;
        };
        self.time_provider
            .current_time()
            .is_some_and(|now| now.as_secs() <= not_after)
    }
}

/// Records the expiration of every chain the inner verifier accepts.
#[derive(Debug)]
struct ExpiryRecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expirations: Arc<ChainExpirations>,
}

impl ServerCertVerifier for ExpiryRecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.expirations.record(
            server_name,
            chain_not_after(end_entity, intermediates, now.as_secs()),
        );
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// rustls's in-memory session cache, gated by [`ChainExpirations`].
#[derive(Debug)]
struct ChainBoundSessionStore {
    sessions: ClientSessionMemoryCache,
    expirations: Arc<ChainExpirations>,
}

impl ClientSessionStore for ChainBoundSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.sessions.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.sessions.kx_hint(server_name)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        if self.expirations.allows_reuse(&server_name) {
            self.sessions.set_tls12_session(server_name, value);
        }
    }

    // Both lookups fetch the session before they read the expiration. The
    // chain a stored session descends from was recorded before the session was
    // stored, so the expiration read afterwards always covers it.
    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let session = self.sessions.tls12_session(server_name)?;
        self.expirations
            .allows_reuse(server_name)
            .then_some(session)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.sessions.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        if self.expirations.allows_reuse(&server_name) {
            self.sessions.insert_tls13_ticket(server_name, value);
        }
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let ticket = self.sessions.take_tls13_ticket(server_name)?;
        self.expirations.allows_reuse(server_name).then_some(ticket)
    }
}

/// When an accepted chain expires, in Unix seconds: the earliest `notAfter` of
/// the leaf and of every certificate sent with it.
///
/// A certificate already expired at `now` cannot be part of the path the
/// verifier just accepted, so a server that still sends an unused expired
/// certificate does not lose session reuse. A certificate whose validity cannot
/// be read counts as expired.
pub(crate) fn chain_not_after(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: u64,
) -> u64 {
    let mut earliest = certificate_not_after(end_entity).unwrap_or(0);
    for intermediate in intermediates {
        match certificate_not_after(intermediate) {
            Some(not_after) if not_after < now => {}
            not_after => earliest = earliest.min(not_after.unwrap_or(0)),
        }
    }
    earliest
}

fn certificate_not_after(certificate: &CertificateDer<'_>) -> Option<u64> {
    let (_, parsed) = X509Certificate::from_der(certificate.as_ref()).ok()?;
    u64::try_from(parsed.validity().not_after.timestamp()).ok()
}

/// Verifies the server's chain but accepts a certificate issued for another
/// name, for sinks that let an operator turn off only the hostname check.
#[derive(Debug)]
pub(crate) struct AnyServerNameVerifier {
    roots: RootCertStore,
    algorithms: WebPkiSupportedAlgorithms,
}

impl AnyServerNameVerifier {
    pub(crate) fn new(roots: RootCertStore) -> Self {
        Self {
            roots,
            algorithms: crate::fips::base_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for AnyServerNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let certificate = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &certificate,
            &self.roots,
            intermediates,
            now,
            self.algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
