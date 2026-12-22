//! Outbound session reuse (`tls::client_sessions`).
//!
//! A resumed handshake carries no certificate, so the server verifier does not
//! run. Each test performs real in-memory handshakes against a server that
//! issues sessions, under a clock the test moves: the second connection's
//! handshake kind tells whether the client offered a cached session, and a full
//! handshake with an expired certificate fails.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ferrum_edge::_test_support::outbound_chain_not_after_for_test;
use ferrum_edge::tls::client_sessions::{OutboundClientConfigBuilder, SessionReuse};
use ferrum_edge::tls::{TlsPolicy, backend_client_config_builder, build_server_verifier_with_crls};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::{CertificateError, ClientConfig, ClientConnection, HandshakeKind, ServerConfig};
use rustls::{ServerConnection, SupportedProtocolVersion};
use time::OffsetDateTime;

const HOST: &str = "client-resumption.test";
const OTHER_HOST: &str = "other-origin.test";
const VERSIONS: [&SupportedProtocolVersion; 2] = [&rustls::version::TLS12, &rustls::version::TLS13];

/// Where every test clock starts. Certificates are dated around it.
const START: u64 = 1_700_000_000;

#[derive(Debug)]
struct Clock(AtomicU64);

impl Clock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(START)))
    }

    /// Move to `offset` seconds after [`START`].
    fn set(&self, offset: u64) {
        self.0.store(START + offset, Ordering::Relaxed);
    }
}

impl rustls::time_provider::TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        let now = Duration::from_secs(self.0.load(Ordering::Relaxed));
        Some(UnixTime::since_unix_epoch(now))
    }
}

/// `offset` seconds after [`START`]; negative offsets are before it.
fn at(offset: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(START as i64 + offset).expect("test date")
}

struct Authority {
    cert: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

fn authority_params(name: &str, expires: i64) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = at(-3_600);
    params.not_after = at(expires);
    params
}

impl Authority {
    fn root() -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("root key");
        let params = authority_params("session reuse root", 86_400);
        let cert = params.self_signed(&key).expect("root cert").der().clone();
        let issuer = Issuer::new(params, key);
        Self { cert, issuer }
    }

    fn intermediate(&self, expires: i64) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("intermediate key");
        let params = authority_params("session reuse intermediate", expires);
        let cert = params
            .signed_by(&key, &self.issuer)
            .expect("intermediate cert")
            .der()
            .clone();
        let issuer = Issuer::new(params, key);
        Self { cert, issuer }
    }

    fn verifier(&self) -> Arc<WebPkiServerVerifier> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).expect("client root");
        build_server_verifier_with_crls(roots, &[]).expect("server verifier")
    }

    /// A certificate for `host` that expires `expires` seconds after [`START`].
    fn leaf(&self, host: &str, expires: i64) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
        let mut params = CertificateParams::new(vec![host.to_string()]).expect("leaf params");
        params.not_before = at(-3_600);
        params.not_after = at(expires);
        let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
        Leaf {
            cert: cert.der().clone(),
            key: key.serialize_der(),
        }
    }
}

struct Leaf {
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Leaf {
    /// A session-issuing server that presents this certificate, then `extra`.
    fn server(
        &self,
        version: &'static SupportedProtocolVersion,
        extra: &[&CertificateDer<'static>],
    ) -> Arc<ServerConfig> {
        let mut chain = vec![self.cert.clone()];
        chain.extend(extra.iter().map(|cert| (*cert).clone()));
        let provider = Arc::new(crate::ring_provider::provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .expect("server protocol version")
            .with_no_client_auth()
            .with_single_cert(chain, PrivatePkcs8KeyDer::from(self.key.clone()).into())
            .expect("server cert");
        Arc::new(config)
    }
}

fn builder(clock: &Arc<Clock>) -> OutboundClientConfigBuilder {
    let provider = Arc::new(crate::ring_provider::provider());
    OutboundClientConfigBuilder::new(provider, &VERSIONS)
        .expect("client protocol versions")
        .with_time_provider(Arc::clone(clock) as Arc<dyn rustls::time_provider::TimeProvider>)
}

/// A client that trusts `root` and reuses sessions until the chain expires.
fn bounded_client(root: &Authority, clock: &Arc<Clock>) -> Arc<ClientConfig> {
    Arc::new(
        builder(clock)
            .with_server_verifier(root.verifier(), SessionReuse::UntilChainExpires)
            .with_no_client_auth(),
    )
}

fn exchange(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    for _ in 0..32 {
        let mut progressed = false;
        if client.wants_write() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).expect("client write");
            server
                .read_tls(&mut Cursor::new(wire))
                .expect("server read");
            server.process_new_packets()?;
            progressed = true;
        }
        if server.wants_write() {
            let mut wire = Vec::new();
            server.write_tls(&mut wire).expect("server write");
            client
                .read_tls(&mut Cursor::new(wire))
                .expect("client read");
            client.process_new_packets()?;
            progressed = true;
        }
        if !progressed {
            assert!(!client.is_handshaking() && !server.is_handshaking());
            return Ok(());
        }
    }
    panic!("handshake did not quiesce");
}

/// One new connection, and how it was handshaken.
fn connect_to(
    host: &'static str,
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> Result<HandshakeKind, rustls::Error> {
    let name = ServerName::try_from(host).expect("server name");
    let mut client = ClientConnection::new(Arc::clone(client), name)?;
    let mut server = ServerConnection::new(Arc::clone(server))?;
    exchange(&mut client, &mut server)?;
    Ok(client.handshake_kind().expect("completed handshake"))
}

fn connect(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> Result<HandshakeKind, rustls::Error> {
    connect_to(HOST, client, server)
}

fn assert_expired(result: Result<HandshakeKind, rustls::Error>, label: &str) {
    assert!(
        matches!(
            result,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. }
            ))
        ),
        "{label}: an expired chain must be refused, got {result:?}"
    );
}

#[test]
fn a_session_is_reused_only_until_the_server_certificate_expires() {
    let root = Authority::root();
    let leaf = root.leaf(HOST, 60);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = bounded_client(&root, &clock);
        let server = leaf.server(version, &[]);
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
        // Each resumed connection stores fresh sessions; none of them outlives
        // the certificate.
        for offset in [1, 20, 40, 60] {
            clock.set(offset);
            assert_eq!(
                connect(&client, &server),
                Ok(HandshakeKind::Resumed),
                "{version:?} at +{offset}s"
            );
        }
        clock.set(61);
        assert_expired(connect(&client, &server), &format!("{version:?}"));
    }
}

#[test]
fn an_intermediate_that_expires_first_ends_reuse() {
    let root = Authority::root();
    let intermediate = root.intermediate(60);
    let leaf = intermediate.leaf(HOST, 600);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = bounded_client(&root, &clock);
        let server = leaf.server(version, &[&intermediate.cert]);
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
        clock.set(60);
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Resumed));
        clock.set(61);
        assert_expired(connect(&client, &server), &format!("{version:?}"));
    }
}

/// A server that renews its certificate keeps accepting sessions from before.
/// Sessions of the old and the new chain cannot be told apart, so the first
/// expiration stays the bound: afterwards every connection is verified.
#[test]
fn a_renewed_server_is_verified_again_once_the_first_certificate_expires() {
    let root = Authority::root();
    let first = root.leaf(HOST, 60);
    let renewal = root.leaf(HOST, 600);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = bounded_client(&root, &clock);
        let server = first.server(version, &[]);
        let mut renewed = (*server).clone();
        renewed.cert_resolver = renewal.server(version, &[]).cert_resolver.clone();
        let renewed = Arc::new(renewed);

        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
        clock.set(30);
        assert_eq!(connect(&client, &renewed), Ok(HandshakeKind::Resumed));
        clock.set(61);
        for _ in 0..2 {
            assert_eq!(
                connect(&client, &renewed),
                Ok(HandshakeKind::Full),
                "{version:?}: the renewed chain must reach the verifier"
            );
        }
        clock.set(601);
        assert_expired(connect(&client, &renewed), &format!("{version:?}"));
    }
}

/// Several origins can answer for one server name with different certificates.
#[test]
fn the_earliest_chain_bounds_every_origin_of_a_server_name() {
    let root = Authority::root();
    let long_lived = root.leaf(HOST, 600);
    let short_lived = root.leaf(HOST, 60);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = bounded_client(&root, &clock);
        let long_lived = long_lived.server(version, &[]);
        let short_lived = short_lived.server(version, &[]);
        assert_eq!(connect(&client, &long_lived), Ok(HandshakeKind::Full));
        // The other origin cannot use the offered session.
        assert_eq!(connect(&client, &short_lived), Ok(HandshakeKind::Full));
        connect(&client, &long_lived).expect("return to the first origin");
        assert_eq!(connect(&client, &long_lived), Ok(HandshakeKind::Resumed));
        clock.set(61);
        assert_eq!(
            connect(&client, &long_lived),
            Ok(HandshakeKind::Full),
            "{version:?}: the shorter chain ends reuse for the whole name"
        );
        assert_expired(connect(&client, &short_lived), &format!("{version:?}"));
    }
}

/// Backends that differ only in server name share one client config.
#[test]
fn server_names_sharing_a_config_are_bounded_separately() {
    let root = Authority::root();
    let expiring = root.leaf(HOST, 60);
    let long_lived = root.leaf(OTHER_HOST, 600);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = bounded_client(&root, &clock);
        let expiring = expiring.server(version, &[]);
        let long_lived = long_lived.server(version, &[]);
        assert_eq!(
            connect_to(HOST, &client, &expiring),
            Ok(HandshakeKind::Full)
        );
        assert_eq!(
            connect_to(OTHER_HOST, &client, &long_lived),
            Ok(HandshakeKind::Full)
        );
        clock.set(61);
        assert_expired(
            connect_to(HOST, &client, &expiring),
            &format!("{version:?}"),
        );
        assert_eq!(
            connect_to(OTHER_HOST, &client, &long_lived),
            Ok(HandshakeKind::Resumed),
            "{version:?}: another server's expiration must not end this one's reuse"
        );
    }
}

#[test]
fn an_unused_expired_certificate_in_the_chain_does_not_end_reuse() {
    let root = Authority::root();
    let stale = root.intermediate(-10);
    let leaf = root.leaf(HOST, 600);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = bounded_client(&root, &clock);
        let server = leaf.server(version, &[&stale.cert]);
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Resumed));
    }
}

/// Also the control for the tests above: this server still honors the session
/// after its certificate expired, so only the client's bound ends reuse.
#[test]
fn a_client_that_verifies_nothing_keeps_reusing_sessions() {
    let root = Authority::root();
    let leaf = root.leaf(HOST, 60);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = Arc::new(
            builder(&clock)
                .without_server_verification()
                .with_no_client_auth(),
        );
        let server = leaf.server(version, &[]);
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
        clock.set(61);
        assert_eq!(connect(&client, &server), Ok(HandshakeKind::Resumed));
    }
}

#[test]
fn a_client_that_must_verify_each_connection_never_reuses_a_session() {
    let root = Authority::root();
    let leaf = root.leaf(HOST, 600);
    for version in VERSIONS {
        let clock = Clock::new();
        let client = Arc::new(
            builder(&clock)
                .with_server_verifier(root.verifier(), SessionReuse::Never)
                .with_no_client_auth(),
        );
        let server = leaf.server(version, &[]);
        for _ in 0..2 {
            assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
        }
    }
}

#[test]
fn a_config_without_trust_anchors_completes_no_handshake() {
    let root = Authority::root();
    let server = root.leaf(HOST, 600).server(&rustls::version::TLS13, &[]);
    let client = Arc::new(builder(&Clock::new()).trusting_no_server());
    assert!(connect(&client, &server).is_err());
}

#[test]
fn enforced_revocation_selects_no_reuse() {
    // Only the presence of enforced CRLs matters; the bytes are never parsed.
    let crls = [CertificateRevocationListDer::from(vec![0x30, 0x00])];
    assert_eq!(SessionReuse::for_crls(&crls), SessionReuse::Never);
    assert_eq!(SessionReuse::for_crls(&[]), SessionReuse::UntilChainExpires);
    assert_eq!(SessionReuse::for_revocation(true), SessionReuse::Never);
    assert_eq!(
        SessionReuse::for_revocation(false),
        SessionReuse::UntilChainExpires
    );
}

/// The backend builder keeps ordinary backends resuming, with the policy's
/// session cache or the default one.
#[test]
fn backend_builder_reuses_sessions_with_and_without_a_policy() {
    let policy = TlsPolicy {
        protocol_versions: VERSIONS.to_vec(),
        crypto_provider: Arc::new(crate::ring_provider::provider()),
        prefer_server_cipher_order: false,
        session_cache_size: 123,
        early_data_max_size: 0,
    };
    let root = Authority::root();
    let leaf = root.leaf(HOST, 600);
    for version in VERSIONS {
        for policy in [None, Some(&policy)] {
            let clock = Clock::new();
            let client = Arc::new(
                backend_client_config_builder(policy)
                    .expect("backend builder")
                    .with_time_provider(clock)
                    .with_server_verifier(root.verifier(), SessionReuse::for_crls(&[]))
                    .with_no_client_auth(),
            );
            let server = leaf.server(version, &[]);
            assert_eq!(connect(&client, &server), Ok(HandshakeKind::Full));
            assert_eq!(connect(&client, &server), Ok(HandshakeKind::Resumed));
        }
    }
}

#[test]
fn a_chain_expires_with_its_earliest_usable_certificate() {
    fn expires(end_entity: &[u8], intermediates: &[&[u8]]) -> u64 {
        outbound_chain_not_after_for_test(end_entity, intermediates, START)
    }

    let root = Authority::root();
    let leaf = root.leaf(HOST, 600).cert;
    let sooner = root.intermediate(60).cert;
    let stale = root.intermediate(-10).cert;
    let unreadable: &[u8] = &[0x30, 0x00];

    assert_eq!(expires(&leaf, &[]), START + 600);
    assert_eq!(expires(&leaf, &[&sooner]), START + 60);
    assert_eq!(expires(&leaf, &[&sooner, &stale]), START + 60);
    assert_eq!(expires(&leaf, &[&stale]), START + 600);
    // The leaf always counts, even one a permissive verifier accepted expired.
    assert_eq!(expires(&stale, &[&leaf]), START - 10);
    // An unknown validity allows no reuse at all.
    assert_eq!(expires(unreadable, &[]), 0);
    assert_eq!(expires(&leaf, &[unreadable]), 0);
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|error| panic!("read {dir:?}: {error}"));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Source text without comment lines and inline `#[cfg(test)]` modules. rustfmt
/// puts the brace that closes such a module in column 0.
fn production_code(source: &str) -> String {
    let mut code = Vec::new();
    let mut lines = source.lines().peekable();
    while let Some(line) = lines.next() {
        let opens_test_module = line == "#[cfg(test)]"
            && lines
                .peek()
                .is_some_and(|next| next.contains("mod ") && next.ends_with('{'));
        if opens_test_module {
            for skipped in lines.by_ref() {
                if skipped == "}" {
                    break;
                }
            }
        } else if !line.trim_start().starts_with("//") {
            code.push(line);
        }
    }
    code.join("\n")
}

/// Every production source file, as a repository path and its code.
fn production_sources() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut paths = Vec::new();
    rust_sources(&root.join("src"), &mut paths);
    rust_sources(&root.join("custom_plugins"), &mut paths);
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let relative = path.strip_prefix(&root).expect("under root");
            let relative = relative.to_string_lossy().replace('\\', "/");
            let source = std::fs::read_to_string(path)
                .unwrap_or_else(|error| panic!("read {path:?}: {error}"));
            (relative, production_code(&source))
        })
        // Test-only files are declared `#[cfg(test)]` by their parent module.
        .filter(|(path, _)| !path.ends_with("_tests.rs"))
        .collect()
}

const SESSION_MODULE: &str = "src/tls/client_sessions.rs";

/// Files that may reuse sessions without deriving the choice from the enforced
/// CRLs, and why.
const UNCONDITIONAL_REUSE: &[(&str, &str)] = &[
    (SESSION_MODULE, "defines the policy"),
    (
        "src/plugins/utils/http_client.rs",
        "clients with no gateway CRL to enforce; the CRL path names `Never`",
    ),
    (
        "src/modes/mesh/app_probe.rs",
        "loopback probes of the local application",
    ),
    (
        "src/tls/acme.rs",
        "one client per order step, with no gateway CRL to enforce",
    ),
];

/// Files whose verified reqwest clients keep reqwest's own TLS config, and why.
const REQWEST_TLS_CONFIG: &[(&str, &str)] = &[
    (
        "src/admin/api_specs/external_refs.rs",
        "one client per fetch",
    ),
    ("src/secrets/azure.rs", "one client per secret resolution"),
    ("src/secrets/vault.rs", "one client per secret resolution"),
];

#[test]
fn every_outbound_client_config_states_its_session_policy() {
    let sources = production_sources();
    let offenders = |markers: &[&str], allowed: &dyn Fn(&str, &str) -> bool| -> Vec<String> {
        sources
            .iter()
            .filter(|(_, code)| markers.iter().any(|marker| code.contains(marker)))
            .filter(|(path, code)| !allowed(path, code))
            .map(|(path, _)| path.clone())
            .collect()
    };

    let raw = offenders(
        &[
            "ClientConfig::builder_with_provider(",
            "ClientConfig::builder_with_details(",
            "Resumption::",
        ],
        &|path, _| path == SESSION_MODULE,
    );
    assert!(
        raw.is_empty(),
        "build outbound rustls configs with `tls::client_sessions::OutboundClientConfigBuilder`: \
         a resumed handshake skips the server verifier, so the config must bound session reuse. \
         Raw configs in: {raw:?}"
    );

    // Calls that build a library's own config, or a connector around it.
    let library = offenders(
        &[
            "with_provider_and_platform_verifier(",
            "with_provider_and_native_roots(",
            ".rustls_https_connector",
            ".rustls_client_config(",
        ],
        &|_, code| code.contains("without_session_reuse(config.rustls_client_config()"),
    );
    assert!(
        library.is_empty(),
        "a config that a library builds reuses sessions without a bound: build it here, or pass \
         it through `tls::client_sessions::without_session_reuse`. Library configs in: \
         {library:?}"
    );

    let unconditional = offenders(&["SessionReuse::UntilChainExpires"], &|path, _| {
        UNCONDITIONAL_REUSE
            .iter()
            .any(|(allowed, _)| *allowed == path)
    });
    assert!(
        unconditional.is_empty(),
        "choose session reuse with `SessionReuse::for_crls` or `for_revocation`, so enforced \
         CRLs are checked on every connection. Unconditional reuse in: {unconditional:?}"
    );

    let reqwest_builders = [
        "reqwest::Client::builder()",
        "reqwest::ClientBuilder::new()",
    ];
    let own_config = offenders(&reqwest_builders, &|path, code| {
        code.contains(".use_preconfigured_tls(")
            || REQWEST_TLS_CONFIG
                .iter()
                .any(|(allowed, _)| *allowed == path)
    });
    assert!(
        own_config.is_empty(),
        "a long-lived verified reqwest client must install a config from \
         `OutboundClientConfigBuilder` with `use_preconfigured_tls`. Missing in: {own_config:?}"
    );

    let code_of = |wanted: &str| {
        sources
            .iter()
            .find(|(path, _)| path == wanted)
            .map(|(_, code)| code.as_str())
            .unwrap_or_else(|| panic!("{wanted} is gone; update this test"))
    };
    for (path, reason) in UNCONDITIONAL_REUSE {
        assert!(
            code_of(path).contains("UntilChainExpires"),
            "stale exemption {path} ({reason})"
        );
    }
    for (path, reason) in REQWEST_TLS_CONFIG {
        assert!(
            reqwest_builders
                .iter()
                .any(|builder| code_of(path).contains(builder)),
            "stale exemption {path} ({reason})"
        );
    }
}

/// The scan above is only as good as its view of production code.
#[test]
fn production_code_keeps_everything_but_comments_and_test_modules() {
    let source = "fn a() {}\n// note\n#[cfg(test)]\nmod tests {\n    fn b() {}\n}\nfn c() {}\n\
                  #[cfg(test)]\nmod external;\n#[cfg(test)]\nfn d() {}\n";
    let code = production_code(source);
    for kept in ["fn a()", "fn c()", "mod external;", "fn d()"] {
        assert!(code.contains(kept), "{kept} must stay visible: {code}");
    }
    for removed in ["note", "fn b()"] {
        assert!(!code.contains(removed), "{removed} must be hidden: {code}");
    }
}
