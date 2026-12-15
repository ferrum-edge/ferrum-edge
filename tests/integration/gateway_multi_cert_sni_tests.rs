//! Live TLS coverage for Gateway multi-certificate SNI selection (#3267/#3268).
//!
//! These drive real rustls handshakes over a real socket against the same
//! `ServerConfig` the data plane installs, and assert on the leaf certificate
//! the server actually presented. Translation-side decisions (which
//! certificates exist, who wins a hostname collision) are covered by
//! `tests/unit/config/gateway_api_frontend_tls_tests.rs`.

use crate::scaffolding::port_registry::TestSocket;

use ferrum_edge::config::EnvConfig;
use ferrum_edge::tls::TlsPolicy;
use ferrum_edge::tls::multi_cert::{
    AcceptedGatewayCertificates, GatewayCertificateBuild, GatewayCertificateInput,
    GatewayMultiCertTlsConfig, MAX_SNI_INDEX_ENTRIES, WithdrawnListeners,
    load_gateway_multi_cert_tls_config, load_gateway_multi_cert_tls_config_with_handshake_scope,
    tls_secret_material_digest_of_material,
};
use rustls::pki_types::ServerName;
use std::sync::{Arc, Once};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static INIT_CRYPTO: Once = Once::new();

fn ensure_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A self-signed leaf written to disk, plus its DER so a handshake result can
/// be compared against the exact certificate that was installed.
struct TestCertificate {
    cert_path: String,
    key_path: String,
    der: Vec<u8>,
}

fn write_certificate(dir: &TempDir, name: &str, sans: &[&str]) -> TestCertificate {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
    let mut params =
        rcgen::CertificateParams::new(sans.iter().map(|san| san.to_string()).collect::<Vec<_>>())
            .expect("certificate params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let certificate = params.self_signed(&key_pair).expect("self-signed cert");

    let cert_path = dir.path().join(format!("{name}.crt"));
    let key_path = dir.path().join(format!("{name}.key"));
    std::fs::write(&cert_path, certificate.pem()).expect("write cert");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");

    TestCertificate {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        der: certificate.der().to_vec(),
    }
}

fn input(
    certificate: &TestCertificate,
    identity: &str,
    hostname: Option<&str>,
    is_default: bool,
) -> GatewayCertificateInput {
    GatewayCertificateInput {
        cert_source: certificate.cert_path.clone(),
        key_source: certificate.key_path.clone(),
        hostname: hostname.map(str::to_string),
        identity: identity.to_string(),
        is_default,
    }
}

fn tls_policy() -> TlsPolicy {
    TlsPolicy::from_env_config(&EnvConfig::default()).expect("default TLS policy")
}

fn server_config(certificates: &[GatewayCertificateInput]) -> Arc<rustls::ServerConfig> {
    load_gateway_multi_cert_tls_config(certificates, None, None, &tls_policy(), 30, 30, &[])
        .expect("multi-certificate server config")
}

/// Attempt one real handshake with the given SNI; `None` when the server
/// refused it (no certificate selected for that name).
async fn handshake_leaf(
    server_config: Arc<rustls::ServerConfig>,
    server_name: &str,
) -> Option<Vec<u8>> {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(server_config);
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let _ = acceptor.accept(stream).await;
    });
    let client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ferrum_edge::tls::NoVerifier))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(addr).await.expect("connect");
    let name = ServerName::try_from(server_name.to_string()).expect("server name");
    let leaf = match connector.connect(name, stream).await {
        Ok(tls_stream) => tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .map(|cert| cert.as_ref().to_vec()),
        Err(_) => None,
    };
    let _ = server.await;
    leaf
}

/// Complete one real handshake with the given SNI and return the leaf the
/// server presented.
async fn presented_leaf(server_config: Arc<rustls::ServerConfig>, server_name: &str) -> Vec<u8> {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(server_config);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        // The handshake is all this test needs; the client drops right after.
        let _ = acceptor.accept(stream).await;
    });

    let mut client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ferrum_edge::tls::NoVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(addr).await.expect("connect");
    let name = ServerName::try_from(server_name.to_string()).expect("server name");
    let tls_stream = connector.connect(name, stream).await.expect("handshake");

    let leaf = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .map(|cert| cert.as_ref().to_vec())
        .expect("server presented a certificate");
    drop(tls_stream);
    let _ = server.await;
    leaf
}

/// The certificate set most cases here share. Callers that destructure must
/// bind `_dir` (not only `..`) so TempDir outlives path reads and handshakes.
struct Fixture {
    _dir: TempDir,
    alpha: TestCertificate,
    beta: TestCertificate,
    wildcard: TestCertificate,
    fallback: TestCertificate,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().expect("temp dir");
    let alpha = write_certificate(&dir, "alpha", &["a.example.com"]);
    let beta = write_certificate(&dir, "beta", &["b.example.com"]);
    let wildcard = write_certificate(&dir, "wildcard", &["*.wild.example.com"]);
    let fallback = write_certificate(&dir, "fallback", &["fallback.example.com"]);
    Fixture {
        _dir: dir,
        alpha,
        beta,
        wildcard,
        fallback,
    }
}

#[tokio::test]
async fn sni_selects_the_certificate_that_names_the_requested_host() {
    ensure_crypto_provider();
    // Bind `_dir` explicitly: `..` would drop TempDir before path reads.
    let Fixture {
        _dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    let config = server_config(&[
        input(&fallback, "ferrum/edge/catch-all", None, true),
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false),
        input(&beta, "ferrum/edge-b/https", Some("b.example.com"), false),
    ]);

    assert_eq!(
        presented_leaf(config.clone(), "a.example.com").await,
        alpha.der,
        "SNI a.example.com must be answered by its own Gateway's certificate"
    );
    assert_eq!(
        presented_leaf(config, "b.example.com").await,
        beta.der,
        "a second Gateway in the same namespace serves its own certificate (#3268)"
    );
}

#[tokio::test]
async fn certificate_san_selects_even_without_a_listener_hostname() {
    ensure_crypto_provider();
    let Fixture {
        _dir, alpha, beta, ..
    } = fixture();
    // Both listeners are catch-all: selection has to come from each leaf's own
    // SANs, which is the shape a Gateway with no `hostname` produces.
    let config = server_config(&[
        input(&alpha, "ferrum/edge-a/https", None, true),
        input(&beta, "ferrum/edge-b/https", None, false),
    ]);

    assert_eq!(
        presented_leaf(config.clone(), "b.example.com").await,
        beta.der
    );
    assert_eq!(presented_leaf(config, "a.example.com").await, alpha.der);
}

#[tokio::test]
async fn wildcard_matches_one_label_only() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        wildcard,
        fallback,
        ..
    } = fixture();
    let config = server_config(&[
        input(&fallback, "ferrum/edge/catch-all", None, true),
        input(
            &wildcard,
            "ferrum/edge/wild",
            Some("*.wild.example.com"),
            false,
        ),
    ]);

    assert_eq!(
        presented_leaf(config.clone(), "shop.wild.example.com").await,
        wildcard.der,
        "one label under the wildcard matches"
    );
    assert_eq!(
        presented_leaf(config.clone(), "deep.shop.wild.example.com").await,
        fallback.der,
        "two labels must NOT match a single-label wildcard (RFC 6125)"
    );
    assert_eq!(
        presented_leaf(config, "wild.example.com").await,
        fallback.der,
        "a wildcard does not cover its own parent domain"
    );
}

#[tokio::test]
async fn exact_match_beats_a_covering_wildcard() {
    ensure_crypto_provider();
    let dir = TempDir::new().expect("temp dir");
    let wildcard = write_certificate(&dir, "wildcard", &["*.example.com"]);
    let exact = write_certificate(&dir, "exact", &["shop.example.com"]);
    let config = server_config(&[
        input(&wildcard, "ferrum/edge/wild", Some("*.example.com"), true),
        input(&exact, "ferrum/edge/shop", Some("shop.example.com"), false),
    ]);

    assert_eq!(
        presented_leaf(config, "shop.example.com").await,
        exact.der,
        "a certificate that names the host outright wins over one that only covers it"
    );
}

#[tokio::test]
async fn unmatched_sni_falls_back_to_the_marked_default() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    let config = server_config(&[
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false),
        input(&beta, "ferrum/edge-b/https", Some("b.example.com"), false),
        input(&fallback, "ferrum/edge/catch-all", None, true),
    ]);

    assert_eq!(
        presented_leaf(config, "unknown.example.org").await,
        fallback.der,
        "an unmatched SNI is answered with the fallback, not a handshake failure"
    );
}

/// SANs per saturating certificate.
///
/// rustls pairs a leaf through webpki, which reads the certificate's top-level
/// DER SEQUENCE with a two-byte length limit (65535 bytes). All
/// `MAX_SNI_INDEX_ENTRIES` names on ONE leaf is roughly 120 KiB and is rejected
/// at load as `BadEncoding` — no resolver would ever see it, and no product
/// change could accept it. Spreading the names over several certificates keeps
/// every leaf servable and models what an alias-heavy catch-all listener with
/// multiple `certificateRefs` actually looks like. 512 names is about 15 KiB.
const SATURATION_SANS_PER_CERTIFICATE: usize = 512;

#[tokio::test]
async fn declared_listener_hostname_survives_certificate_san_index_saturation() {
    ensure_crypto_provider();
    let dir = TempDir::new().expect("temp dir");
    let san_names: Vec<String> = (0..MAX_SNI_INDEX_ENTRIES)
        .map(|index| format!("san-{index}.saturation.example"))
        .collect();
    let saturating: Vec<TestCertificate> = san_names
        .chunks(SATURATION_SANS_PER_CERTIFICATE)
        .enumerate()
        .map(|(part, names)| {
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            write_certificate(&dir, &format!("saturated-{part}"), &refs)
        })
        .collect();
    let declared = write_certificate(&dir, "declared", &["certificate-only.example.net"]);

    // One catch-all listener carrying every saturating certificate, so the
    // SAN pass alone would exhaust the index before the declared hostname.
    let mut certificates: Vec<GatewayCertificateInput> = Vec::new();
    for certificate in &saturating {
        certificates.push(input(certificate, "ferrum/edge/catch-all", None, true));
    }
    let declared_listener = input(
        &declared,
        "ferrum/edge/declared",
        Some("PRIORITY.Example.COM."),
        false,
    );
    certificates.push(declared_listener);
    let config = server_config(&certificates);

    assert_eq!(
        presented_leaf(config, "priority.example.com").await,
        declared.der,
        "certificate SAN aliases must never consume the slot for a later listener's explicit, canonically equivalent hostname"
    );
}

#[tokio::test]
async fn rotating_one_certificate_leaves_the_others_serving() {
    ensure_crypto_provider();
    let dir = TempDir::new().expect("temp dir");
    let alpha = write_certificate(&dir, "alpha", &["a.example.com"]);
    let beta = write_certificate(&dir, "beta", &["b.example.com"]);
    let before = server_config(&[
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), true),
        input(&beta, "ferrum/edge-b/https", Some("b.example.com"), false),
    ]);
    assert_eq!(
        presented_leaf(before.clone(), "b.example.com").await,
        beta.der
    );

    // A rotation replaces the Secret behind one listener only. The data plane
    // rebuilds the whole resolver, so assert the untouched listener is
    // unaffected and the rotated one now presents the new leaf.
    let rotated_beta = write_certificate(&dir, "beta-rotated", &["b.example.com"]);
    let after = server_config(&[
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), true),
        input(
            &rotated_beta,
            "ferrum/edge-b/https",
            Some("b.example.com"),
            false,
        ),
    ]);

    assert_ne!(rotated_beta.der, beta.der);
    assert_eq!(
        presented_leaf(after.clone(), "b.example.com").await,
        rotated_beta.der,
        "the rotated listener presents its new leaf"
    );
    assert_eq!(
        presented_leaf(after, "a.example.com").await,
        alpha.der,
        "an untouched listener keeps serving its own certificate across a sibling's rotation"
    );
    // In-flight config objects are immutable: the pre-rotation snapshot still
    // presents the old leaf, mirroring sessions that negotiated against it.
    assert_eq!(presented_leaf(before, "b.example.com").await, beta.der);
}

/// One listener's certificate that cannot be read (for
/// example a Secret this data plane has no RBAC for) withdraws only that
/// listener. The snapshot still loads, the other listeners keep serving, and
/// the withdrawn listener's hostname refuses handshakes instead of being
/// answered with the fallback certificate.
#[tokio::test]
async fn one_unloadable_certificate_withdraws_only_its_listener() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    let mut broken = input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false);
    broken.cert_source = "/nonexistent/gateway-cert.pem".to_string();

    let config = server_config(&[
        input(&fallback, "ferrum/edge/catch-all", None, true),
        broken,
        input(&beta, "ferrum/edge-b/https", Some("b.example.com"), false),
    ]);

    assert_eq!(
        handshake_leaf(config.clone(), "a.example.com").await,
        None,
        "the withdrawn listener's hostname must refuse, never fall back to another certificate"
    );
    assert_eq!(
        presented_leaf(config.clone(), "b.example.com").await,
        beta.der
    );
    assert_eq!(
        presented_leaf(config, "unmatched.example.com").await,
        fallback.der
    );
}

/// A listener is withdrawn as a whole: one bad certificate among a listener's
/// several `certificateRefs` takes the listener's good one down with it.
#[tokio::test]
async fn a_listener_with_one_unloadable_certificate_is_withdrawn_whole() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    let mut broken = input(&beta, "ferrum/edge-a/https", Some("a.example.com"), false);
    broken.cert_source = "/nonexistent/gateway-cert.pem".to_string();

    let config = server_config(&[
        input(&fallback, "ferrum/edge/catch-all", None, true),
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false),
        broken,
    ]);

    assert_eq!(handshake_leaf(config.clone(), "a.example.com").await, None);
    assert_eq!(
        presented_leaf(config, "unmatched.example.com").await,
        fallback.der
    );
}

/// An unloadable fallback listener leaves unmatched / no-SNI handshakes
/// refused; named listeners keep serving.
#[tokio::test]
async fn an_unloadable_fallback_listener_refuses_unmatched_names_only() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let mut broken_fallback = input(&fallback, "ferrum/edge/catch-all", None, true);
    broken_fallback.key_source = "/nonexistent/gateway-key.pem".to_string();

    let config = server_config(&[
        broken_fallback,
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false),
    ]);

    assert_eq!(
        presented_leaf(config.clone(), "a.example.com").await,
        alpha.der
    );
    assert_eq!(
        handshake_leaf(config, "unmatched.example.com").await,
        None,
        "an unmatched name must not be answered with an unrelated listener's certificate"
    );
}

/// Even when no certificate loads, the loader returns a config (every
/// handshake refused) rather than an error, so the rest of the data plane
/// snapshot still applies.
#[tokio::test]
async fn a_set_with_no_loadable_certificate_refuses_every_handshake() {
    ensure_crypto_provider();
    let Fixture { _dir, alpha, .. } = fixture();
    let mut broken = input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), true);
    broken.cert_source = "/nonexistent/gateway-cert.pem".to_string();

    let config = server_config(&[broken]);
    assert_eq!(handshake_leaf(config.clone(), "a.example.com").await, None);
    assert_eq!(handshake_leaf(config, "other.example.com").await, None);
}

#[test]
fn an_invalid_explicit_listener_hostname_fails_the_whole_set_closed() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let malformed = input(
        &alpha,
        "ferrum/edge-a/https",
        Some("bad host.example.com"),
        false,
    );

    let error = load_gateway_multi_cert_tls_config(
        &[
            input(&fallback, "ferrum/edge/catch-all", None, true),
            malformed,
        ],
        None,
        None,
        &tls_policy(),
        30,
        30,
        &[],
    )
    .expect_err("a malformed declared hostname must reject the whole snapshot");

    assert!(
        error
            .to_string()
            .contains("invalid explicit listener hostname")
    );
    assert!(!error.to_string().contains("bad host.example.com"));
}

#[test]
fn conflicting_explicit_listener_claims_fail_the_runtime_snapshot_closed() {
    ensure_crypto_provider();
    let Fixture {
        _dir, alpha, beta, ..
    } = fixture();

    let error = load_gateway_multi_cert_tls_config(
        &[
            input(
                &alpha,
                "ferrum/edge-a/https",
                Some("shop.example.com"),
                true,
            ),
            input(
                &beta,
                "ferrum/edge-b/https",
                Some("shop.example.com"),
                false,
            ),
        ],
        None,
        None,
        &tls_policy(),
        30,
        30,
        &[],
    )
    .expect_err("a ConfigSync collision must not bypass translator withdrawal");

    assert!(error.to_string().contains("conflicting certificate sets"));
}

#[test]
fn one_listener_identity_cannot_carry_inconsistent_hostnames() {
    ensure_crypto_provider();
    let Fixture {
        _dir, alpha, beta, ..
    } = fixture();

    let error = load_gateway_multi_cert_tls_config(
        &[
            input(&alpha, "ferrum/edge/https", Some("a.example.com"), true),
            input(&beta, "ferrum/edge/https", Some("b.example.com"), false),
        ],
        None,
        None,
        &tls_policy(),
        30,
        30,
        &[],
    )
    .expect_err("one listener must have one consistent hostname claim");

    assert!(error.to_string().contains("inconsistent hostname claims"));
}

/// A certificate whose key does not pair with it is never served: its
/// listener is withdrawn and its hostname refuses handshakes.
#[tokio::test]
async fn a_mismatched_certificate_and_key_pair_is_refused() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    let mut mismatched = input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false);
    mismatched.key_source = beta.key_path.clone();

    let config = server_config(&[
        input(&fallback, "ferrum/edge/catch-all", None, true),
        mismatched,
    ]);

    assert_eq!(
        handshake_leaf(config.clone(), "a.example.com").await,
        None,
        "cert/key mismatch must fail closed for its hostname"
    );
    assert_eq!(
        presented_leaf(config, "unmatched.example.com").await,
        fallback.der
    );
}

#[test]
fn an_empty_certificate_set_is_refused() {
    ensure_crypto_provider();
    let result = load_gateway_multi_cert_tls_config(&[], None, None, &tls_policy(), 30, 30, &[]);
    assert!(result.is_err());
}

#[tokio::test]
async fn an_unmarked_set_still_produces_a_fallback() {
    ensure_crypto_provider();
    let Fixture {
        _dir, alpha, beta, ..
    } = fixture();
    // No entry carries the default marker (an older control plane): the first
    // certificate in the delivered order must take the fallback slot rather
    // than leaving the listener without a credential.
    let config = server_config(&[
        input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false),
        input(&beta, "ferrum/edge-b/https", Some("b.example.com"), false),
    ]);

    assert_eq!(
        presented_leaf(config, "unknown.example.org").await,
        alpha.der
    );
}

#[test]
fn runtime_refuses_a_hand_built_certificate_set_over_the_admission_bound() {
    let certificates: Vec<GatewayCertificateInput> = (0
        ..ferrum_edge::config::types::MAX_FRONTEND_TLS_CERTIFICATE_SOURCES + 1)
        .map(|index| GatewayCertificateInput {
            cert_source: format!("/not-loaded/{index}.crt"),
            key_source: format!("/not-loaded/{index}.key"),
            hostname: None,
            identity: format!("ferrum/edge/listener-{index}"),
            is_default: index == 0,
        })
        .collect();

    let error =
        load_gateway_multi_cert_tls_config(&certificates, None, None, &tls_policy(), 30, 30, &[])
            .expect_err("the runtime must enforce the same resident certificate bound");
    assert!(error.to_string().contains("certificate set exceeds"));
}

/// A configured stapled OCSP response is attached only while exactly one
/// certificate is served, decided from the certificates that actually loaded.
/// When withdrawals leave one survivor and the staple cannot be attached to it
/// (here it cannot even be read), the survivor is served unstapled — exactly
/// as a multi-certificate set is — rather than refusing the set: refusing it
/// would let one listener's unloadable certificate refuse the whole snapshot.
#[tokio::test]
async fn a_withdrawal_never_refuses_the_set_over_a_configured_staple() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let mut broken = input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false);
    broken.cert_source = "/nonexistent/gateway-cert.pem".to_string();
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        broken,
    ];

    let config = load_gateway_multi_cert_tls_config(
        &certificates,
        None,
        Some("/nonexistent/ocsp-response.der"),
        &tls_policy(),
        30,
        30,
        &[],
    )
    .expect("a withdrawal must never refuse the set over the configured staple");
    assert_eq!(
        presented_leaf(config.clone(), "unmatched.example.com").await,
        fallback.der
    );
    assert_eq!(handshake_leaf(config, "a.example.com").await, None);

    // A set that IS one certificate is served unstapled too: the set is
    // delivered by the control plane, so an operator staple that cannot be
    // read must not refuse the snapshot and freeze every listener's
    // configuration.
    let one = load_gateway_multi_cert_tls_config(
        &certificates[..1],
        None,
        Some("/nonexistent/ocsp-response.der"),
        &tls_policy(),
        30,
        30,
        &[],
    )
    .expect("an unreadable staple never refuses a one-certificate set");
    assert_eq!(
        presented_leaf(one, "unmatched.example.com").await,
        fallback.der
    );
}

// ---- Keeping the accepted certificate across a failed re-read ----
//
// The data plane re-reads every listener Secret on each snapshot. A failed
// re-read of a reference that pins its content by digest, and that the last
// accepted build served unchanged, keeps that certificate serving instead of
// withdrawing the listener. These tests read `k8s://` references in a
// namespace that does not exist, so every read fails, which is exactly the
// failed re-read. The previously accepted set is built through the same digest
// check a real build applies, since a successful first `k8s://` load would need
// a Kubernetes API server.

/// A namespace no cluster a developer points these tests at is expected to
/// have, so even with a reachable Kubernetes API every read still fails.
const ABSENT_NAMESPACE: &str = "ferrum-retention-test-absent";

/// A listener input in the control plane's digest-pinned Secret form.
fn pinned_input(
    identity: &str,
    hostname: &str,
    secret: &str,
    digest: &str,
) -> GatewayCertificateInput {
    GatewayCertificateInput {
        cert_source: format!("k8s://{ABSENT_NAMESPACE}/{secret}#tls.crt?sha256={digest}"),
        key_source: format!("k8s://{ABSENT_NAMESPACE}/{secret}#tls.key?sha256={digest}"),
        hostname: Some(hostname.to_string()),
        identity: identity.to_string(),
        is_default: false,
    }
}

/// The digest the control plane pins for a Secret holding `certificate`.
fn material_digest(certificate: &TestCertificate) -> String {
    tls_secret_material_digest_of_material(
        &std::fs::read(&certificate.cert_path).expect("read cert"),
        &std::fs::read(&certificate.key_path).expect("read key"),
    )
}

/// The set a previous accepted build would hold after serving `certificate`
/// for `input` (empty when the material does not match the digest `input`
/// pins, as in a real build).
fn previously_accepted(
    input: &GatewayCertificateInput,
    certificate: &TestCertificate,
) -> AcceptedGatewayCertificates {
    AcceptedGatewayCertificates::with_certificate_for_tests(
        input,
        &std::fs::read(&certificate.cert_path).expect("read cert"),
        &std::fs::read(&certificate.key_path).expect("read key"),
        &tls_policy(),
    )
    .expect("previously accepted certificate")
}

fn load_retaining(
    certificates: &[GatewayCertificateInput],
    previous: &AcceptedGatewayCertificates,
) -> GatewayMultiCertTlsConfig {
    load_building(certificates, previous, GatewayCertificateBuild::Snapshot)
}

fn load_building(
    certificates: &[GatewayCertificateInput],
    previous: &AcceptedGatewayCertificates,
    build: GatewayCertificateBuild,
) -> GatewayMultiCertTlsConfig {
    load_gateway_multi_cert_tls_config_with_handshake_scope(
        certificates,
        None,
        None,
        &tls_policy(),
        30,
        30,
        &[],
        None,
        previous,
        build,
    )
    .expect("a per-listener load failure never refuses the set")
}

#[tokio::test]
async fn a_failed_re_read_of_an_unchanged_pinned_reference_keeps_the_accepted_certificate() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let pinned = pinned_input(
        "ferrum/edge-a/https",
        "a.example.com",
        "alpha-cert",
        &material_digest(&alpha),
    );
    let previous = previously_accepted(&pinned, &alpha);
    assert_eq!(previous.len(), 1);
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        pinned,
    ];

    let loaded = load_retaining(&certificates, &previous);
    assert_eq!(loaded.retained_certificates, 1);
    assert_eq!(loaded.withdrawn_listeners, 0);
    assert_eq!(
        presented_leaf(loaded.config.clone(), "a.example.com").await,
        alpha.der,
        "the listener keeps serving the certificate it was already serving"
    );
    assert_eq!(
        presented_leaf(loaded.config.clone(), "unmatched.example.com").await,
        fallback.der
    );

    // The retained certificate is part of what this build serves, so it is
    // carried into the next build too, and a second failed re-read of the same
    // reference keeps it serving again.
    assert_eq!(loaded.accepted.len(), 1);
    let next = load_retaining(&certificates, &loaded.accepted);
    assert_eq!(next.retained_certificates, 1);
    assert_eq!(
        presented_leaf(next.config, "a.example.com").await,
        alpha.der
    );
}

#[tokio::test]
async fn a_changed_reference_that_cannot_be_loaded_is_withdrawn() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let digest = material_digest(&alpha);
    let previous = previously_accepted(
        &pinned_input(
            "ferrum/edge-a/https",
            "a.example.com",
            "alpha-cert",
            &digest,
        ),
        &alpha,
    );
    assert_eq!(previous.len(), 1);
    // The Secret's content changed: the control plane now sends a new digest.
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        pinned_input("ferrum/edge-a/https", "a.example.com", "alpha-cert", "bbbb"),
    ];

    let loaded = load_retaining(&certificates, &previous);
    assert_eq!(loaded.retained_certificates, 0);
    assert_eq!(loaded.withdrawn_listeners, 1);
    assert!(loaded.accepted.is_empty());
    assert!(
        loaded.withdrawn.retryable.contains("ferrum/edge-a/https"),
        "a Secret read that failed may succeed later, so the listener is retried"
    );
    assert_eq!(
        handshake_leaf(loaded.config, "a.example.com").await,
        None,
        "old content must never stand in for a reference the control plane changed"
    );
}

#[test]
fn a_listener_the_control_plane_removed_is_not_carried_forward() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let digest = material_digest(&alpha);
    let previous = previously_accepted(
        &pinned_input(
            "ferrum/edge-a/https",
            "a.example.com",
            "alpha-cert",
            &digest,
        ),
        &alpha,
    );
    assert_eq!(previous.len(), 1);

    let loaded = load_retaining(
        &[input(&fallback, "ferrum/edge/catch-all", None, true)],
        &previous,
    );
    assert_eq!(loaded.retained_certificates, 0);
    assert!(
        loaded.accepted.is_empty(),
        "a certificate the current snapshot no longer references must not be retained"
    );
}

/// The same reference served under a different listener identity is not the
/// certificate that listener was serving.
#[tokio::test]
async fn retention_is_per_listener_identity() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let digest = material_digest(&alpha);
    let previous = previously_accepted(
        &pinned_input(
            "ferrum/edge-a/https",
            "a.example.com",
            "alpha-cert",
            &digest,
        ),
        &alpha,
    );
    assert_eq!(previous.len(), 1);
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        pinned_input("ferrum/other/https", "a.example.com", "alpha-cert", &digest),
    ];

    let loaded = load_retaining(&certificates, &previous);
    assert_eq!(loaded.retained_certificates, 0);
    assert_eq!(handshake_leaf(loaded.config, "a.example.com").await, None);
}

#[tokio::test]
async fn a_previously_accepted_certificate_that_has_expired_is_withdrawn() {
    ensure_crypto_provider();
    let Fixture { _dir, fallback, .. } = fixture();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
    let mut params =
        rcgen::CertificateParams::new(vec!["a.example.com".to_string()]).expect("params");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(2);
    params.not_after = now - time::Duration::days(1);
    let expired = params.self_signed(&key_pair).expect("expired cert");
    let (cert_pem, key_pem) = (expired.pem(), key_pair.serialize_pem());
    let pinned = pinned_input(
        "ferrum/edge-a/https",
        "a.example.com",
        "alpha-cert",
        &tls_secret_material_digest_of_material(cert_pem.as_bytes(), key_pem.as_bytes()),
    );
    let previous = AcceptedGatewayCertificates::with_certificate_for_tests(
        &pinned,
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        &tls_policy(),
    )
    .expect("previously accepted certificate");
    assert_eq!(previous.len(), 1);

    let loaded = load_retaining(
        &[
            input(&fallback, "ferrum/edge/catch-all", None, true),
            pinned,
        ],
        &previous,
    );
    assert_eq!(loaded.retained_certificates, 0);
    assert_eq!(loaded.withdrawn_listeners, 1);
    assert_eq!(handshake_leaf(loaded.config, "a.example.com").await, None);
}

/// A file path does not pin its content: an unchanged path whose file is now
/// unreadable may have been removed on purpose, so it is withdrawn.
#[tokio::test]
async fn a_failed_re_read_of_an_unpinned_reference_is_withdrawn() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let mut unpinned = input(&alpha, "ferrum/edge-a/https", Some("a.example.com"), false);
    unpinned.cert_source = "/nonexistent/gateway-cert.pem".to_string();
    let previous = previously_accepted(&unpinned, &alpha);
    assert!(
        previous.is_empty(),
        "material read through an unpinned reference is never recorded for retention"
    );

    let loaded = load_retaining(
        &[
            input(&fallback, "ferrum/edge/catch-all", None, true),
            unpinned,
        ],
        &previous,
    );
    assert_eq!(loaded.retained_certificates, 0);
    assert_eq!(loaded.withdrawn_listeners, 1);
    assert_eq!(handshake_leaf(loaded.config, "a.example.com").await, None);
}

/// Material read after the Secret was rotated, but before the control plane
/// published the new digest, does not match the digest its reference still
/// pins. It is served for that build but never recorded, so a later failed
/// re-read of the unchanged reference cannot keep the wrong content serving.
#[tokio::test]
async fn material_that_does_not_match_its_pinned_digest_is_not_retained() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    // The reference pins the digest of `alpha`, but `beta` is what was read.
    let pinned = pinned_input(
        "ferrum/edge-a/https",
        "a.example.com",
        "alpha-cert",
        &material_digest(&alpha),
    );
    let previous = previously_accepted(&pinned, &beta);
    assert!(previous.is_empty());

    let loaded = load_retaining(
        &[
            input(&fallback, "ferrum/edge/catch-all", None, true),
            pinned,
        ],
        &previous,
    );
    assert_eq!(loaded.retained_certificates, 0);
    assert_eq!(loaded.withdrawn_listeners, 1);
    assert_eq!(handshake_leaf(loaded.config, "a.example.com").await, None);
}

// ---- Retrying listeners withdrawn over a failed read ----
//
// The data plane stages the applied snapshot again in the background while a
// listener is withdrawn because its certificate could not be read. These pin
// what that retry relies on from the loader: which withdrawals are retryable,
// that a retry serves a listener once its source reads, and that a retry does
// not read again what the committed resolver already serves.

/// A listener whose certificate cannot be read is withdrawn as retryable, and
/// a retry of the same set serves it once the source reads.
#[tokio::test]
async fn a_listener_withdrawn_over_a_failed_read_is_served_by_a_retry_once_it_reads() {
    ensure_crypto_provider();
    let Fixture {
        _dir: dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let pending_cert = dir.path().join("pending.crt");
    let pending_key = dir.path().join("pending.key");
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        GatewayCertificateInput {
            cert_source: pending_cert.to_string_lossy().into_owned(),
            key_source: pending_key.to_string_lossy().into_owned(),
            hostname: Some("a.example.com".to_string()),
            identity: "ferrum/edge-a/https".to_string(),
            is_default: false,
        },
    ];

    let staged = load_building(
        &certificates,
        &AcceptedGatewayCertificates::default(),
        GatewayCertificateBuild::Snapshot,
    );
    assert_eq!(staged.withdrawn_listeners, 1);
    assert!(staged.withdrawn.all.contains("ferrum/edge-a/https"));
    assert!(staged.withdrawn.retryable.contains("ferrum/edge-a/https"));
    assert_eq!(
        handshake_leaf(staged.config.clone(), "a.example.com").await,
        None
    );

    // Still unreadable: the retry reaches the same outcome.
    let unchanged = load_building(
        &certificates,
        &staged.accepted,
        GatewayCertificateBuild::Retry { round: 0 },
    );
    assert_eq!(unchanged.withdrawn, staged.withdrawn);

    std::fs::copy(&alpha.cert_path, &pending_cert).expect("certificate becomes readable");
    std::fs::copy(&alpha.key_path, &pending_key).expect("key becomes readable");
    // A later round reads in a different order; the served set is the same.
    let retried = load_building(
        &certificates,
        &staged.accepted,
        GatewayCertificateBuild::Retry { round: 1 },
    );
    assert_eq!(retried.withdrawn, WithdrawnListeners::default());
    assert_eq!(
        presented_leaf(retried.config.clone(), "a.example.com").await,
        alpha.der
    );
    assert_eq!(
        presented_leaf(retried.config, "unmatched.example.com").await,
        fallback.der
    );
}

/// Material that was read but cannot be served (expired, or a certificate
/// and key that do not pair) withdraws its listener without a retry: reading
/// it again returns the same material until the control plane changes it.
#[test]
fn material_that_reads_but_cannot_be_served_is_not_retryable() {
    ensure_crypto_provider();
    let Fixture {
        _dir: dir,
        alpha,
        beta,
        fallback,
        ..
    } = fixture();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
    let mut params =
        rcgen::CertificateParams::new(vec!["c.example.com".to_string()]).expect("params");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(2);
    params.not_after = now - time::Duration::days(1);
    let expired = params.self_signed(&key_pair).expect("expired cert");
    let expired_cert = dir.path().join("expired.crt");
    let expired_key = dir.path().join("expired.key");
    std::fs::write(&expired_cert, expired.pem()).expect("write expired cert");
    std::fs::write(&expired_key, key_pair.serialize_pem()).expect("write expired key");

    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        GatewayCertificateInput {
            cert_source: expired_cert.to_string_lossy().into_owned(),
            key_source: expired_key.to_string_lossy().into_owned(),
            hostname: Some("c.example.com".to_string()),
            identity: "ferrum/edge-c/https".to_string(),
            is_default: false,
        },
        GatewayCertificateInput {
            cert_source: alpha.cert_path.clone(),
            key_source: beta.key_path.clone(),
            hostname: Some("b.example.com".to_string()),
            identity: "ferrum/edge-b/https".to_string(),
            is_default: false,
        },
    ];

    let loaded = load_retaining(&certificates, &AcceptedGatewayCertificates::default());
    assert_eq!(loaded.withdrawn_listeners, 2);
    assert!(loaded.withdrawn.all.contains("ferrum/edge-c/https"));
    assert!(loaded.withdrawn.all.contains("ferrum/edge-b/https"));
    assert!(
        loaded.withdrawn.retryable.is_empty(),
        "only a new snapshot can change material that was read: {:?}",
        loaded.withdrawn.retryable
    );
}

/// A certificate that is not valid yet (a renewal whose `notBefore` is just
/// ahead of this data plane's clock) becomes servable without any change, so
/// its listener is retried, unlike an expired one.
#[test]
fn a_certificate_that_is_not_valid_yet_is_retryable() {
    ensure_crypto_provider();
    let Fixture {
        _dir: dir,
        fallback,
        ..
    } = fixture();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
    let mut params =
        rcgen::CertificateParams::new(vec!["a.example.com".to_string()]).expect("params");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now + time::Duration::days(1);
    params.not_after = now + time::Duration::days(30);
    let pending = params.self_signed(&key_pair).expect("future cert");
    let pending_cert = dir.path().join("future.crt");
    let pending_key = dir.path().join("future.key");
    std::fs::write(&pending_cert, pending.pem()).expect("write future cert");
    std::fs::write(&pending_key, key_pair.serialize_pem()).expect("write future key");
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        GatewayCertificateInput {
            cert_source: pending_cert.to_string_lossy().into_owned(),
            key_source: pending_key.to_string_lossy().into_owned(),
            hostname: Some("a.example.com".to_string()),
            identity: "ferrum/edge-a/https".to_string(),
            is_default: false,
        },
    ];

    let loaded = load_retaining(&certificates, &AcceptedGatewayCertificates::default());
    assert!(loaded.withdrawn.all.contains("ferrum/edge-a/https"));
    assert!(
        loaded.withdrawn.retryable.contains("ferrum/edge-a/https"),
        "a not-yet-valid certificate is retried: {:?}",
        loaded.withdrawn
    );
}

/// A retry keeps a listener the applied build withdrew for a reason only a
/// new snapshot can change, even once its source would read and serve: a
/// retry must not serve material the control plane has not published again
/// (or a certificate a staple reported revoked). A snapshot reads it again.
#[tokio::test]
async fn a_retry_keeps_a_withdrawal_only_a_snapshot_can_change() {
    ensure_crypto_provider();
    let Fixture {
        _dir: dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
    let mut params =
        rcgen::CertificateParams::new(vec!["a.example.com".to_string()]).expect("params");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(2);
    params.not_after = now - time::Duration::days(1);
    let expired = params.self_signed(&key_pair).expect("expired cert");
    let listener_cert = dir.path().join("listener.crt");
    let listener_key = dir.path().join("listener.key");
    std::fs::write(&listener_cert, expired.pem()).expect("write expired cert");
    std::fs::write(&listener_key, key_pair.serialize_pem()).expect("write expired key");
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        GatewayCertificateInput {
            cert_source: listener_cert.to_string_lossy().into_owned(),
            key_source: listener_key.to_string_lossy().into_owned(),
            hostname: Some("a.example.com".to_string()),
            identity: "ferrum/edge-a/https".to_string(),
            is_default: false,
        },
    ];

    let staged = load_building(
        &certificates,
        &AcceptedGatewayCertificates::default(),
        GatewayCertificateBuild::Snapshot,
    );
    assert!(staged.withdrawn.all.contains("ferrum/edge-a/https"));
    assert!(staged.withdrawn.retryable.is_empty());

    std::fs::copy(&alpha.cert_path, &listener_cert).expect("replace certificate");
    std::fs::copy(&alpha.key_path, &listener_key).expect("replace key");

    for round in 0..certificates.len() {
        let retried = load_building(
            &certificates,
            &staged.accepted,
            GatewayCertificateBuild::Retry { round },
        );
        assert_eq!(retried.withdrawn, staged.withdrawn, "round {round}");
        assert_eq!(
            handshake_leaf(retried.config.clone(), "a.example.com").await,
            None,
            "a retry keeps the listener withdrawn (round {round})"
        );
    }

    let restaged = load_building(
        &certificates,
        &staged.accepted,
        GatewayCertificateBuild::Snapshot,
    );
    assert_eq!(restaged.withdrawn, WithdrawnListeners::default());
    assert_eq!(
        presented_leaf(restaged.config, "a.example.com").await,
        alpha.der
    );
}

/// A retry reuses the certificate the committed resolver serves for an
/// unchanged digest-pinned reference without reading it again, so a retry
/// reads only the listeners that are not serving. (The reference here names
/// a namespace that does not exist, so a read would fail and be counted as a
/// retained certificate; the snapshot build shows that.)
#[tokio::test]
async fn a_retry_does_not_re_read_a_served_pinned_certificate() {
    ensure_crypto_provider();
    let Fixture {
        _dir,
        alpha,
        fallback,
        ..
    } = fixture();
    let pinned = pinned_input(
        "ferrum/edge-a/https",
        "a.example.com",
        "alpha-cert",
        &material_digest(&alpha),
    );
    let previous = previously_accepted(&pinned, &alpha);
    assert_eq!(previous.len(), 1);
    let certificates = [
        input(&fallback, "ferrum/edge/catch-all", None, true),
        pinned,
    ];

    let retried = load_building(
        &certificates,
        &previous,
        GatewayCertificateBuild::Retry { round: 0 },
    );
    assert_eq!(retried.retained_certificates, 0, "nothing was read");
    assert_eq!(retried.withdrawn, WithdrawnListeners::default());
    assert_eq!(retried.accepted.len(), 1, "it is still carried forward");
    assert_eq!(
        presented_leaf(retried.config, "a.example.com").await,
        alpha.der
    );

    let staged = load_building(&certificates, &previous, GatewayCertificateBuild::Snapshot);
    assert_eq!(staged.retained_certificates, 1, "a snapshot reads it again");
}
