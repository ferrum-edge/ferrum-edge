//! The opt-in post-quantum hybrid group `X25519MLKEM768` (issue #8097).
//!
//! `FERRUM_TLS_KEY_EXCHANGE_GROUPS` may name it on both build profiles. The
//! rest of the gateway must not notice: with the variable unset, the groups and
//! key shares in every ClientHello, and the group a server picks, are the
//! classical ones they were before. These tests read the ClientHello off the
//! wire and complete handshakes rather than inspecting configuration, because
//! rustls offers and accepts whatever its provider carries.
//!
//! The module name starts with `fips_` on purpose: the FIPS Build & Test lane
//! runs the unit binary with the `tls::fips_` filter, so both profiles are
//! covered. Handshakes through the real TCP and HTTP/3 listeners are in
//! `tests/integration/http3_frontend/hybrid_key_exchange_tests.rs`.

use std::io::Cursor;
use std::sync::Arc;

use ferrum_edge::config::EnvConfig;
use ferrum_edge::fips;
use ferrum_edge::tls::client_sessions::SessionReuse;
use ferrum_edge::tls::{
    TlsPolicy, backend_client_config_builder, build_server_verifier_with_crls,
    load_tls_config_with_client_auth,
};
use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection, SupportedProtocolVersion,
};

const HOST: &str = "hybrid.test";
const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
/// ML-KEM-768 encapsulation key (1184 bytes) followed by an X25519 public key.
const HYBRID_CLIENT_SHARE: usize = 1184 + 32;
const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// What an unset `FERRUM_TLS_KEY_EXCHANGE_GROUPS` offers, and the size of the
/// one key share that goes with it. The FIPS module implements no X25519.
#[cfg(not(feature = "fips"))]
const DEFAULT_GROUPS: &[NamedGroup] = &[NamedGroup::X25519, NamedGroup::secp256r1];
#[cfg(feature = "fips")]
const DEFAULT_GROUPS: &[NamedGroup] = &[NamedGroup::secp256r1];
#[cfg(not(feature = "fips"))]
const DEFAULT_SHARE: usize = 32;
#[cfg(feature = "fips")]
const DEFAULT_SHARE: usize = 65;

/// A classical group this build can put beside the hybrid.
const CLASSICAL: &str = if cfg!(feature = "fips") {
    "secp256r1"
} else {
    "X25519"
};

fn env(groups: Option<&str>, max_version: &str) -> EnvConfig {
    EnvConfig {
        tls_curves: groups.map(str::to_string),
        tls_max_version: max_version.to_string(),
        ..EnvConfig::default()
    }
}

fn policy(groups: Option<&str>) -> TlsPolicy {
    TlsPolicy::from_env_config(&env(groups, "1.3")).expect("the policy must parse")
}

fn names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

/// Groups for a peer that is not the gateway, so no expectation depends on the
/// lookup under test.
fn peer_groups(groups: &[NamedGroup]) -> Vec<&'static dyn SupportedKxGroup> {
    groups
        .iter()
        .map(|name| match *name {
            NamedGroup::X25519MLKEM768 => rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            NamedGroup::X25519 => rustls::crypto::ring::kx_group::X25519,
            NamedGroup::secp256r1 => rustls::crypto::ring::kx_group::SECP256R1,
            other => panic!("the peer fixture has no {other:?}"),
        })
        .collect()
}

fn peer_provider(groups: &[NamedGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: peer_groups(groups),
        ..crate::ring_provider::provider()
    })
}

/// A server identity, on disk for the gateway's loader and in memory for a peer.
struct Identity {
    _dir: tempfile::TempDir,
    cert_path: String,
    key_path: String,
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Identity {
    fn new() -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("server key");
        let cert = CertificateParams::new(vec![HOST.to_string()])
            .expect("server params")
            .self_signed(&key)
            .expect("server cert");
        let dir = tempfile::TempDir::new().expect("temp dir");
        let write = |name: &str, pem: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, pem).expect("write PEM");
            path.to_string_lossy().into_owned()
        };
        Self {
            cert_path: write("cert.pem", cert.pem()),
            key_path: write("key.pem", key.serialize_pem()),
            cert: cert.der().clone(),
            key: key.serialize_der(),
            _dir: dir,
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.clone()).expect("client root");
        roots
    }

    /// The gateway's own HTTPS server configuration.
    fn gateway_server(&self, policy: &TlsPolicy) -> Arc<ServerConfig> {
        load_tls_config_with_client_auth(
            &self.cert_path,
            &self.key_path,
            None,
            false,
            policy,
            30,
            30,
            &[],
        )
        .expect("gateway server config")
    }

    /// The gateway's own backend client configuration. `None` is the path of
    /// every client built straight from the base provider.
    fn gateway_client(&self, policy: Option<&TlsPolicy>) -> ClientConfig {
        let verifier = build_server_verifier_with_crls(self.roots(), &[]).expect("server verifier");
        backend_client_config_builder(policy)
            .expect("gateway client builder")
            .with_server_verifier(verifier, SessionReuse::for_crls(&[]))
            .with_no_client_auth()
    }

    fn peer_server(&self, groups: &[NamedGroup]) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(peer_provider(groups))
                .with_safe_default_protocol_versions()
                .expect("peer server versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![self.cert.clone()],
                    PrivatePkcs8KeyDer::from(self.key.clone()).into(),
                )
                .expect("peer server cert"),
        )
    }

    fn peer_client(
        &self,
        groups: &[NamedGroup],
        versions: &[&'static SupportedProtocolVersion],
    ) -> ClientConfig {
        ClientConfig::builder_with_provider(peer_provider(groups))
            .with_protocol_versions(versions)
            .expect("peer client versions")
            .with_root_certificates(self.roots())
            .with_no_client_auth()
    }
}

struct Negotiated {
    group: NamedGroup,
    kind: HandshakeKind,
}

/// Complete an in-memory handshake. Both ends must report the same group.
fn handshake(client: ClientConfig, server: Arc<ServerConfig>) -> Negotiated {
    let mut client = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from(HOST).expect("server name"),
    )
    .expect("client connection");
    let mut server = ServerConnection::new(server).expect("server connection");
    for _ in 0..32 {
        let mut progressed = false;
        if client.wants_write() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).expect("client write");
            let mut wire = Cursor::new(wire);
            while (wire.position() as usize) < wire.get_ref().len() {
                server.read_tls(&mut wire).expect("server read");
                server.process_new_packets().expect("server process");
            }
            progressed = true;
        }
        if server.wants_write() {
            let mut wire = Vec::new();
            server.write_tls(&mut wire).expect("server write");
            let mut wire = Cursor::new(wire);
            while (wire.position() as usize) < wire.get_ref().len() {
                client.read_tls(&mut wire).expect("client read");
                client.process_new_packets().expect("client process");
            }
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    assert!(
        !client.is_handshaking() && !server.is_handshaking(),
        "the handshake did not complete"
    );
    let group = client
        .negotiated_key_exchange_group()
        .expect("client group")
        .name();
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .expect("server group")
            .name(),
        group
    );
    Negotiated {
        group,
        kind: client.handshake_kind().expect("handshake kind"),
    }
}

/// The `supported_groups` and `key_share` extensions of a ClientHello.
struct ClientHello {
    offered: Vec<NamedGroup>,
    shares: Vec<(NamedGroup, usize)>,
    wire_len: usize,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        head
    }

    fn u8(&mut self) -> usize {
        usize::from(self.take(1)[0])
    }

    fn u16(&mut self) -> u16 {
        let bytes = self.take(2);
        u16::from_be_bytes([bytes[0], bytes[1]])
    }

    /// A `u16`-length-prefixed field.
    fn field(&mut self) -> Reader<'a> {
        let len = usize::from(self.u16());
        Reader(self.take(len))
    }
}

/// The first flight `config` puts on the wire.
fn client_hello(config: ClientConfig) -> ClientHello {
    const SUPPORTED_GROUPS: u16 = 10;
    const KEY_SHARE: u16 = 51;

    let mut client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(HOST).expect("server name"),
    )
    .expect("client connection");
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).expect("client write");
    }

    let mut record = Reader(&wire);
    assert_eq!(record.u8(), 22, "a handshake record");
    record.take(2);
    let mut hello = record.field();
    assert!(record.0.is_empty(), "the ClientHello is one record");
    assert_eq!(hello.u8(), 1, "a ClientHello");
    // Length (3), legacy version (2), random (32).
    hello.take(3 + 2 + 32);
    let session_id = hello.u8();
    hello.take(session_id);
    hello.field(); // cipher suites
    let compression = hello.u8();
    hello.take(compression);

    let mut parsed = ClientHello {
        offered: Vec::new(),
        shares: Vec::new(),
        wire_len: wire.len(),
    };
    let mut extensions = hello.field();
    while !extensions.0.is_empty() {
        let kind = extensions.u16();
        let mut body = extensions.field();
        match kind {
            SUPPORTED_GROUPS => {
                let mut groups = body.field();
                while !groups.0.is_empty() {
                    parsed.offered.push(NamedGroup::from(groups.u16()));
                }
            }
            KEY_SHARE => {
                let mut shares = body.field();
                while !shares.0.is_empty() {
                    let group = NamedGroup::from(shares.u16());
                    parsed.shares.push((group, shares.field().0.len()));
                }
            }
            _ => {}
        }
    }
    parsed
}

// ── Defaults ────────────────────────────────────────────────────────────────

#[test]
fn an_unset_list_keeps_the_policy_client_hello_classical() {
    let identity = Identity::new();
    let policy = policy(None);
    assert_eq!(names(&policy.crypto_provider), DEFAULT_GROUPS);

    let hello = client_hello(identity.gateway_client(Some(&policy)));
    assert_eq!(hello.offered, DEFAULT_GROUPS);
    assert_eq!(hello.shares, [(DEFAULT_GROUPS[0], DEFAULT_SHARE)]);
}

/// Every client built without a `TlsPolicy` takes the base provider as it is:
/// SPIFFE mesh mTLS, log sinks, probes, Kubernetes, ACME, third-party clients.
#[test]
fn clients_built_from_the_base_provider_are_unchanged() {
    let identity = Identity::new();
    let hello = client_hello(identity.gateway_client(None));

    #[cfg(not(feature = "fips"))]
    assert_eq!(hello.offered, fips::ORDINARY_PROFILE_KX_GROUP_ORDER);
    // The module's own provider has always carried the hybrid, last.
    #[cfg(feature = "fips")]
    assert_eq!(hello.offered, fips::FIPS_PROFILE_KX_GROUP_ORDER);
    assert_eq!(hello.shares, [(DEFAULT_GROUPS[0], DEFAULT_SHARE)]);
}

#[test]
fn a_default_server_keeps_its_classical_choice_for_a_hybrid_first_client() {
    let identity = Identity::new();
    let client = identity.peer_client(
        &[HYBRID, NamedGroup::X25519, NamedGroup::secp256r1],
        &[&rustls::version::TLS12, &rustls::version::TLS13],
    );
    let negotiated = handshake(client, identity.gateway_server(&policy(None)));
    assert_eq!(negotiated.group, DEFAULT_GROUPS[0]);
}

#[cfg(not(feature = "fips"))]
#[test]
fn the_ordinary_base_provider_reaches_the_hybrid_only_by_name() {
    let provider = fips::base_crypto_provider();
    assert!(!names(&provider).contains(&HYBRID));
    assert!(fips::kx_group(HYBRID).is_none());

    let selected = fips::selectable_kx_group(&provider, HYBRID).expect("the opt-in group");
    assert_eq!(selected.name(), HYBRID);
    // The classical groups stay the base provider's own.
    let classical = fips::selectable_kx_group(&provider, NamedGroup::X25519).expect("X25519");
    let base = fips::kx_group(NamedGroup::X25519).expect("X25519");
    assert!(std::ptr::addr_eq(classical, base));
    // Only the documented group is an opt-in one.
    for other in [NamedGroup::MLKEM768, NamedGroup::secp256r1MLKEM768] {
        assert!(fips::selectable_kx_group(&provider, other).is_none());
    }
}

// ── Selection ───────────────────────────────────────────────────────────────

#[test]
fn the_operators_order_is_kept() {
    let first = policy(Some(&format!("X25519MLKEM768,{CLASSICAL}")));
    assert_eq!(names(&first.crypto_provider), [HYBRID, DEFAULT_GROUPS[0]]);

    let last = policy(Some(&format!("{CLASSICAL}, x25519mlkem768")));
    assert_eq!(names(&last.crypto_provider), [DEFAULT_GROUPS[0], HYBRID]);
}

#[test]
fn a_hybrid_first_list_leads_the_client_hello_with_the_hybrid_share() {
    let identity = Identity::new();
    let policy = policy(Some(&format!("X25519MLKEM768,{CLASSICAL}")));
    let hello = client_hello(identity.gateway_client(Some(&policy)));

    assert_eq!(hello.offered, [HYBRID, DEFAULT_GROUPS[0]]);
    assert_eq!(hello.shares[0], (HYBRID, HYBRID_CLIENT_SHARE));
    // With X25519 also listed, its share goes along, so a server without the
    // hybrid needs no second round trip.
    #[cfg(not(feature = "fips"))]
    assert_eq!(hello.shares[1..], [(NamedGroup::X25519, 32)]);
    // The hybrid carries X25519 inside, but the FIPS list cannot name it.
    #[cfg(feature = "fips")]
    assert_eq!(hello.shares.len(), 1);
    // More than one minimum-size QUIC Initial, which is what the HTTP/3
    // integration tests rely on.
    assert!(hello.wire_len > 1200, "{} bytes", hello.wire_len);
}

#[test]
fn a_hybrid_enabled_server_negotiates_it_wherever_the_list_names_it() {
    let identity = Identity::new();
    for groups in [
        format!("X25519MLKEM768,{CLASSICAL}"),
        format!("{CLASSICAL},X25519MLKEM768"),
    ] {
        let client = identity.peer_client(&[HYBRID, NamedGroup::X25519], TLS13);
        let negotiated = handshake(client, identity.gateway_server(&policy(Some(&groups))));
        assert_eq!(negotiated.group, HYBRID, "{groups}");
        assert_eq!(negotiated.kind, HandshakeKind::Full, "{groups}");
    }
}

#[test]
fn classical_clients_still_reach_a_hybrid_enabled_server() {
    let identity = Identity::new();
    let policy = policy(Some(&format!("X25519MLKEM768,{CLASSICAL}")));
    for versions in [TLS12, TLS13] {
        let client = identity.peer_client(&[DEFAULT_GROUPS[0]], versions);
        let negotiated = handshake(client, identity.gateway_server(&policy));
        assert_eq!(negotiated.group, DEFAULT_GROUPS[0]);
        assert_eq!(negotiated.kind, HandshakeKind::Full);
    }
}

#[test]
fn a_hybrid_first_gateway_client_uses_it_or_falls_back() {
    let identity = Identity::new();
    let policy = policy(Some(&format!("X25519MLKEM768,{CLASSICAL}")));

    let capable = identity.peer_server(&[DEFAULT_GROUPS[0], HYBRID]);
    let negotiated = handshake(identity.gateway_client(Some(&policy)), capable);
    assert_eq!(negotiated.group, HYBRID);
    assert_eq!(negotiated.kind, HandshakeKind::Full);

    let classical = identity.peer_server(&[DEFAULT_GROUPS[0]]);
    let negotiated = handshake(identity.gateway_client(Some(&policy)), classical);
    assert_eq!(negotiated.group, DEFAULT_GROUPS[0]);
    // The classical share was already there; see the ClientHello test above.
    #[cfg(not(feature = "fips"))]
    assert_eq!(negotiated.kind, HandshakeKind::Full);
    #[cfg(feature = "fips")]
    assert_eq!(negotiated.kind, HandshakeKind::FullWithHelloRetryRequest);
}

// ── Refusals ────────────────────────────────────────────────────────────────

fn refusal(env: &EnvConfig) -> String {
    TlsPolicy::from_env_config(env)
        .expect_err("the policy must be refused")
        .to_string()
}

#[test]
fn unknown_and_draft_hybrid_names_are_refused() {
    for name in [
        "MLKEM768",
        "SecP256r1MLKEM768",
        "X25519Kyber768Draft00",
        "X25519-MLKEM768",
        "0x11ec",
    ] {
        let message = refusal(&env(Some(&format!("{CLASSICAL},{name}")), "1.3"));
        assert!(message.contains("Unknown curve/group"), "{message}");
        assert!(message.contains("`X25519MLKEM768`"), "{message}");
    }
}

#[test]
fn a_tls12_only_policy_needs_a_classical_group() {
    let message = refusal(&env(Some("X25519MLKEM768"), "1.2"));
    for expected in [
        "`FERRUM_TLS_KEY_EXCHANGE_GROUPS`",
        "`X25519MLKEM768`",
        "`FERRUM_TLS_MAX_VERSION`",
    ] {
        assert!(message.contains(expected), "{message}");
    }

    // TLS 1.3 is enabled here, but with no TLS 1.3 suite it is never negotiated.
    let suites_only_tls12 = EnvConfig {
        tls_cipher_suites: Some("ECDHE-ECDSA-AES128-GCM-SHA256".to_string()),
        ..env(Some("X25519MLKEM768"), "1.3")
    };
    let message = refusal(&suites_only_tls12);
    assert!(message.contains("`FERRUM_TLS_CIPHER_SUITES`"), "{message}");

    // Beside a classical group the hybrid is simply never offered at TLS 1.2.
    let identity = Identity::new();
    let policy =
        TlsPolicy::from_env_config(&env(Some(&format!("X25519MLKEM768,{CLASSICAL}")), "1.2"))
            .expect("a classical group remains");
    let hello = client_hello(identity.gateway_client(Some(&policy)));
    assert_eq!(hello.offered, [DEFAULT_GROUPS[0]]);
    assert!(hello.shares.is_empty(), "TLS 1.2 has no key_share");
    let client = identity.peer_client(&[DEFAULT_GROUPS[0]], TLS12);
    let negotiated = handshake(client, identity.gateway_server(&policy));
    assert_eq!(negotiated.group, DEFAULT_GROUPS[0]);
}

#[test]
fn a_hybrid_only_list_is_accepted_while_tls13_can_be_negotiated() {
    let identity = Identity::new();
    let policy = policy(Some("X25519MLKEM768"));
    assert_eq!(names(&policy.crypto_provider), [HYBRID]);
    let client = identity.peer_client(&[HYBRID, NamedGroup::X25519], TLS13);
    let negotiated = handshake(client, identity.gateway_server(&policy));
    assert_eq!(negotiated.group, HYBRID);
}

/// A policy with no negotiable version at all is not this check's to judge: its
/// own error has to come from whatever builds a listener from it.
#[test]
fn a_suite_list_that_matches_no_version_is_not_blamed_on_the_groups() {
    let mismatched = EnvConfig {
        tls_min_version: "1.3".to_string(),
        tls_cipher_suites: Some("ECDHE-ECDSA-AES128-GCM-SHA256".to_string()),
        ..env(Some(CLASSICAL), "1.3")
    };
    TlsPolicy::from_env_config(&mismatched).expect("not a key-exchange error");
}

#[cfg(feature = "fips")]
#[test]
fn the_fips_build_selects_the_modules_hybrid_and_still_refuses_x25519() {
    let policy = policy(Some("secp256r1,X25519MLKEM768"));
    assert_eq!(
        names(&policy.crypto_provider),
        [NamedGroup::secp256r1, HYBRID]
    );
    assert!(policy.crypto_provider.kx_groups.iter().all(|g| g.fips()));

    let message = refusal(&env(Some("X25519MLKEM768,X25519"), "1.3"));
    assert!(message.contains("not implemented"), "{message}");
}
