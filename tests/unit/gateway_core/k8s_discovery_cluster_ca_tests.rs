//! Issue #7612: Kubernetes EndpointSlice discovery must verify the in-cluster
//! API server against the mounted service-account CA.
//!
//! A standard cluster (kind, kubeadm, managed control planes) serves the API
//! with a certificate issued by the cluster CA, which no public root store
//! contains. The shared plugin client trusts only the platform roots (or the
//! operator's `FERRUM_TLS_CA_BUNDLE_PATH`, which *replaces* them), so the
//! documented in-cluster setup could never complete a discovery poll. These
//! tests stand up an HTTPS "API server" whose certificate is signed by a
//! private cluster CA and drive the discoverer against it.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ferrum_edge::config::{BackendEgressPolicy, PoolConfig};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::plugins::PluginHttpClient;
use ferrum_edge::service_discovery::ServiceDiscoverer;
use ferrum_edge::service_discovery::kubernetes::{KubernetesClusterCa, KubernetesDiscoverer};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SA_TOKEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/k8s_discovery_sa_token.txt"
);

struct ClusterCa {
    cert_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn cluster_ca(common_name: &str) -> ClusterCa {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    let cert = params.self_signed(&key_pair).expect("self-sign CA");
    ClusterCa {
        cert_pem: cert.pem(),
        issuer: Issuer::new(params, key_pair),
    }
}

/// Serving certificate for the loopback API server, issued by `ca`.
fn api_server_cert(ca: &ClusterCa) -> (String, String) {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
    params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "kube-apiserver");
    let cert = params.signed_by(&key_pair, &ca.issuer).expect("sign leaf");
    (cert.pem(), key_pair.serialize_pem())
}

const ENDPOINT_SLICES: &str = r#"{"items":[{"addressType":"IPv4","ports":[{"name":"http","port":8080}],"endpoints":[{"addresses":["10.244.0.10"],"conditions":{"ready":true}},{"addresses":["10.244.0.11"],"conditions":{"ready":true}}]}]}"#;

/// HTTPS API server answering every request with a two-endpoint
/// EndpointSliceList and closing the connection.
async fn spawn_api_server(cert_pem: &str, key_pem: &str) -> u16 {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("leaf cert");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("leaf key");
    let provider = Arc::new(ferrum_edge::fips::base_crypto_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind API server");
    let port = listener.local_addr().expect("API server address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&buf[..read]),
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{}",
                    ENDPOINT_SLICES.len(),
                    ENDPOINT_SLICES
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

/// The gateway's shared plugin client with no operator CA bundle: platform
/// roots only, as in the documented in-cluster deployment.
fn shared_plugin_client(tls_no_verify: bool) -> PluginHttpClient {
    plugin_client_with_ca_bundle(tls_no_verify, None)
}

/// The shared plugin client with an operator `FERRUM_TLS_CA_BUNDLE_PATH`.
fn plugin_client_with_ca_bundle(tls_no_verify: bool, ca_bundle: Option<&str>) -> PluginHttpClient {
    PluginHttpClient::new(
        &PoolConfig::default(),
        DnsCache::new(DnsConfig::default()),
        1_000,
        0,
        100,
        tls_no_verify,
        ca_bundle,
        Arc::new(Vec::new()),
        "default",
        BackendEgressPolicy::unrestricted(),
        Arc::new(Vec::new()),
        0,
    )
}

fn discoverer(http_client: &PluginHttpClient, port: u16) -> KubernetesDiscoverer {
    KubernetesDiscoverer::new(
        http_client.get().expect("shared plugin client"),
        "edge".to_string(),
        "users-api".to_string(),
        Some("http".to_string()),
        None,
        1,
    )
    .with_api_url(format!("https://127.0.0.1:{port}"))
    .with_sa_token_path(SA_TOKEN_PATH.to_string())
}

fn write_file(contents: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().expect("temp file");
    file.write_all(contents.as_bytes())
        .expect("write temp file");
    file
}

fn sorted_hosts(snapshot: &ferrum_edge::service_discovery::DiscoverySnapshot) -> Vec<String> {
    let mut hosts: Vec<String> = snapshot
        .targets()
        .iter()
        .map(|target| format!("{}:{}", target.host, target.port))
        .collect();
    hosts.sort();
    hosts
}

#[tokio::test]
async fn in_cluster_discovery_trusts_the_service_account_ca() {
    let ca = cluster_ca("kind-cluster-ca");
    let (cert_pem, key_pem) = api_server_cert(&ca);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let http_client = shared_plugin_client(false);

    // The shared client alone cannot verify a cluster-CA-signed API server:
    // this is the failure every poll hit with the documented setup.
    let error = discoverer(&http_client, port)
        .discover()
        .await
        .expect_err("platform roots do not contain the cluster CA");
    let message = format!("{error:#}").to_ascii_lowercase();
    assert!(
        message.contains("certificate"),
        "the discovery failure must name the TLS cause, got: {message}"
    );
    assert!(
        !message.contains("127.0.0.1"),
        "the discovery failure must not echo the API URL, got: {message}"
    );

    // With the mounted service-account CA, both ready peers are discovered.
    let ca_file = write_file(&ca.cert_pem);
    let snapshot = discoverer(&http_client, port)
        .with_cluster_ca(KubernetesClusterCa::new(
            http_client.clone(),
            ca_file.path().to_string_lossy().into_owned(),
        ))
        .discover()
        .await
        .expect("cluster-CA-verified discovery succeeds");
    assert_eq!(
        sorted_hosts(&snapshot),
        vec!["10.244.0.10:8080", "10.244.0.11:8080"]
    );
}

#[tokio::test]
async fn cluster_ca_is_reread_and_a_foreign_ca_is_refused() {
    let ca = cluster_ca("cluster-ca");
    let (cert_pem, key_pem) = api_server_cert(&ca);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let http_client = shared_plugin_client(false);
    let ca_file = write_file(&ca.cert_pem);
    let discoverer = discoverer(&http_client, port).with_cluster_ca(KubernetesClusterCa::new(
        http_client.clone(),
        ca_file.path().to_string_lossy().into_owned(),
    ));
    assert_eq!(
        discoverer
            .discover()
            .await
            .expect("trusted cluster CA")
            .targets()
            .len(),
        2
    );

    // The trust is exactly the mounted CA: after it is replaced by an
    // unrelated CA, the same API server is no longer trusted.
    let foreign = cluster_ca("foreign-ca");
    std::fs::write(ca_file.path(), foreign.cert_pem.as_bytes()).expect("rotate CA file");
    assert!(
        discoverer.discover().await.is_err(),
        "an API server not issued by the mounted CA must be refused"
    );

    // Restoring the issuing CA restores discovery without a restart.
    std::fs::write(ca_file.path(), ca.cert_pem.as_bytes()).expect("restore CA file");
    assert_eq!(
        discoverer
            .discover()
            .await
            .expect("restored cluster CA")
            .targets()
            .len(),
        2
    );
}

#[tokio::test]
async fn unusable_cluster_ca_fails_closed_and_absent_ca_keeps_the_shared_client() {
    let ca = cluster_ca("cluster-ca");
    let (cert_pem, key_pem) = api_server_cert(&ca);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let http_client = shared_plugin_client(false);

    // An existing but invalid CA file fails the poll closed (last-known
    // targets are kept by the caller) instead of widening trust.
    let garbage = write_file("not a certificate");
    let error = discoverer(&http_client, port)
        .with_cluster_ca(KubernetesClusterCa::new(
            http_client.clone(),
            garbage.path().to_string_lossy().into_owned(),
        ))
        .discover()
        .await
        .expect_err("an invalid CA bundle must not be accepted");
    assert!(
        format!("{error:#}").contains("service-account CA"),
        "got: {error:#}"
    );

    // No service-account mount: the shared client (and its trust store) is
    // used unchanged, so this private CA stays untrusted.
    let missing = tempfile::tempdir().expect("temp dir");
    let absent = missing.path().join("ca.crt");
    assert!(
        discoverer(&http_client, port)
            .with_cluster_ca(KubernetesClusterCa::new(
                http_client.clone(),
                absent.to_string_lossy().into_owned()
            ))
            .discover()
            .await
            .is_err()
    );

    // Gateway-wide `FERRUM_TLS_NO_VERIFY` still applies to discovery.
    let no_verify = shared_plugin_client(true);
    assert_eq!(
        discoverer(&no_verify, port)
            .with_cluster_ca(KubernetesClusterCa::new(
                no_verify.clone(),
                absent.to_string_lossy().into_owned()
            ))
            .discover()
            .await
            .expect("verification disabled gateway-wide")
            .targets()
            .len(),
        2
    );
}

/// Every Kubernetes discoverer of a runtime shares one cluster-CA client (and
/// so one API connection pool), and it is rebuilt only when the CA changes.
#[tokio::test]
async fn discoverers_share_one_cluster_ca_client_rebuilt_only_on_rotation() {
    let ca = cluster_ca("cluster-ca");
    let (cert_pem, key_pem) = api_server_cert(&ca);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let http_client = shared_plugin_client(false);
    let ca_file = write_file(&ca.cert_pem);
    let trust = KubernetesClusterCa::new(
        http_client.clone(),
        ca_file.path().to_string_lossy().into_owned(),
    );
    let first = discoverer(&http_client, port).with_cluster_ca(Arc::clone(&trust));
    let second = discoverer(&http_client, port).with_cluster_ca(Arc::clone(&trust));
    for _ in 0..3 {
        assert_eq!(first.discover().await.expect("first").targets().len(), 2);
        assert_eq!(second.discover().await.expect("second").targets().len(), 2);
    }
    assert_eq!(trust.client_builds_for_tests(), 1);

    // A rotation overlap bundle (new CA + current CA) is a change: one rebuild,
    // and the API server issued by the current CA is still trusted.
    let next = cluster_ca("next-cluster-ca");
    std::fs::write(
        ca_file.path(),
        format!("{}{}", next.cert_pem, ca.cert_pem).as_bytes(),
    )
    .expect("rotate CA file");
    assert_eq!(first.discover().await.expect("overlap").targets().len(), 2);
    assert_eq!(second.discover().await.expect("overlap").targets().len(), 2);
    assert_eq!(trust.client_builds_for_tests(), 2);
}

/// An operator `FERRUM_TLS_CA_BUNDLE_PATH` that already verified the API
/// server keeps doing so once the cluster CA is honoured: the dedicated client
/// trusts the cluster CA *and* the gateway bundle, never less than before.
#[tokio::test]
async fn gateway_ca_bundle_stays_trusted_alongside_the_cluster_ca() {
    let enterprise = cluster_ca("enterprise-ca");
    let (cert_pem, key_pem) = api_server_cert(&enterprise);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let bundle = write_file(&enterprise.cert_pem);
    let bundle_path = bundle.path().to_string_lossy().into_owned();
    let http_client = plugin_client_with_ca_bundle(false, Some(&bundle_path));

    // The mounted cluster CA did not issue this API server certificate; the
    // operator's bundle did.
    let unrelated = cluster_ca("cluster-ca");
    let ca_file = write_file(&unrelated.cert_pem);
    let snapshot = discoverer(&http_client, port)
        .with_cluster_ca(KubernetesClusterCa::new(
            http_client.clone(),
            ca_file.path().to_string_lossy().into_owned(),
        ))
        .discover()
        .await
        .expect("the gateway CA bundle still verifies the API server");
    assert_eq!(snapshot.targets().len(), 2);
}

/// Every supported `FERRUM_TLS_CA_BUNDLE_PATH` source form works here, not
/// only a filesystem path: inline PEM is loaded by the same material loader
/// the shared plugin client uses.
#[tokio::test]
async fn inline_pem_gateway_ca_bundle_stays_trusted() {
    let enterprise = cluster_ca("enterprise-ca");
    let (cert_pem, key_pem) = api_server_cert(&enterprise);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let http_client = plugin_client_with_ca_bundle(false, Some(&enterprise.cert_pem));

    let unrelated = cluster_ca("cluster-ca");
    let ca_file = write_file(&unrelated.cert_pem);
    let snapshot = discoverer(&http_client, port)
        .with_cluster_ca(KubernetesClusterCa::new(
            http_client.clone(),
            ca_file.path().to_string_lossy().into_owned(),
        ))
        .discover()
        .await
        .expect("an inline-PEM gateway CA bundle still verifies the API server");
    assert_eq!(snapshot.targets().len(), 2);
}

/// A valid gateway CA bundle never masks an invalid mounted `ca.crt`: the
/// poll still fails closed.
#[tokio::test]
async fn invalid_cluster_ca_fails_closed_even_with_a_gateway_ca_bundle() {
    let enterprise = cluster_ca("enterprise-ca");
    let (cert_pem, key_pem) = api_server_cert(&enterprise);
    let port = spawn_api_server(&cert_pem, &key_pem).await;
    let bundle = write_file(&enterprise.cert_pem);
    let bundle_path = bundle.path().to_string_lossy().into_owned();
    let http_client = plugin_client_with_ca_bundle(false, Some(&bundle_path));

    let garbage = write_file("not a certificate");
    let error = discoverer(&http_client, port)
        .with_cluster_ca(KubernetesClusterCa::new(
            http_client.clone(),
            garbage.path().to_string_lossy().into_owned(),
        ))
        .discover()
        .await
        .expect_err("an invalid mounted CA must fail the poll closed");
    assert!(
        format!("{error:#}").contains("service-account CA"),
        "got: {error:#}"
    );
}
