//! Integration tests for the dimpl-based DTLS module.

use crate::scaffolding::ports::bind_dtls;

use crate::scaffolding::port_registry::TestSocket;

use ferrum_edge::config::types::Proxy;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

struct GeneratedCa {
    cert_pem: String,
    cert_der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

struct GeneratedCert {
    cert_pem: String,
    key_pem: String,
}

fn generate_ca(cn: &str) -> GeneratedCa {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate CA key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    let cert = params.self_signed(&key_pair).expect("self-sign CA");
    let cert_pem = cert.pem();
    let cert_der = cert.der().to_vec();
    GeneratedCa {
        cert_pem,
        cert_der,
        issuer: Issuer::new(params, key_pair),
    }
}

fn generate_intermediate_ca(parent: &GeneratedCa, cn: &str) -> GeneratedCa {
    let key_pair =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate intermediate key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("intermediate params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    let cert = params
        .signed_by(&key_pair, &parent.issuer)
        .expect("sign intermediate");
    let cert_der = cert.der().to_vec();
    GeneratedCa {
        cert_pem: cert.pem(),
        cert_der,
        issuer: Issuer::new(params, key_pair),
    }
}

fn generate_signed_cert(ca: &GeneratedCa, cn: &str, sans: &[&str]) -> GeneratedCert {
    let key_pair =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
    let san_strings: Vec<String> = sans.iter().map(|s| s.to_string()).collect();
    let mut params = CertificateParams::new(san_strings).expect("leaf params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let cert = params.signed_by(&key_pair, &ca.issuer).expect("sign leaf");
    GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
    }
}

/// Generate a leaf that exercises client-certificate path validation.
///
/// `WebPkiClientVerifier` requires the `clientAuth` purpose. Reusing the
/// server-certificate fixture above would make both the trusted control and the
/// untrusted-CA case fail before trust-anchor selection, leaving the latter
/// assertion vacuous.
fn generate_client_auth_cert(ca: &GeneratedCa, cn: &str, sans: &[&str]) -> GeneratedCert {
    let key_pair =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate client key");
    let san_strings: Vec<String> = sans.iter().map(|s| s.to_string()).collect();
    let mut params = CertificateParams::new(san_strings).expect("client leaf params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let cert = params
        .signed_by(&key_pair, &ca.issuer)
        .expect("sign client leaf");
    GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
    }
}

fn write_pem(dir: &tempfile::TempDir, name: &str, data: &str) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, data).expect("write PEM");
    path.to_string_lossy().into_owned()
}

fn build_dtls_proxy(backend_host: &str, backend_port: u16, ca_path: Option<String>) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "dtls-proxy-test",
        "listen_path": "/",
        "backend_scheme": "dtls",
        "backend_host": backend_host,
        "backend_port": backend_port,
        "listen_port": 40123,
        "backend_tls_verify_server_cert": true,
        "backend_tls_server_ca_cert_path": ca_path,
    }))
    .expect("build DTLS proxy");
    // resolved_tls is #[serde(skip)], so populate it from proxy fields for direct-backend proxies
    proxy.resolved_tls = ferrum_edge::config::types::BackendTlsConfig::from_proxy(&proxy);
    proxy
}

async fn drain_dtls_client_outputs(
    client: &mut dimpl::Dtls,
    socket: &UdpSocket,
    out_buf: &mut [u8],
    next_timeout: &mut Option<Instant>,
    connected: &mut bool,
    received: &mut Option<Vec<u8>>,
) -> Result<(), anyhow::Error> {
    let mut saw_timeout_after_connected = false;
    for _ in 0..128 {
        match client.poll_output(out_buf) {
            dimpl::Output::Packet(data) => {
                socket.send(data).await?;
            }
            dimpl::Output::Timeout(t) => {
                *next_timeout = Some(t);
                if *connected && !saw_timeout_after_connected {
                    saw_timeout_after_connected = true;
                    continue;
                }
                break;
            }
            dimpl::Output::Connected => {
                *connected = true;
            }
            dimpl::Output::ApplicationData(data) => {
                *received = Some(data.to_vec());
            }
            dimpl::Output::PeerCert(_)
            | dimpl::Output::PeerCertChain(_)
            | dimpl::Output::KeyingMaterial(_, _) => {}
            _ => {}
        }
    }
    Ok(())
}

async fn strict_dtls13_round_trip(
    server_addr: std::net::SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, anyhow::Error> {
    let socket = UdpSocket::bind_test("127.0.0.1:0").await?;
    socket.connect(server_addr).await?;

    let config = Arc::new(
        dimpl::Config::builder()
            .use_server_cookie(false)
            .build()
            .expect("build strict client config"),
    );
    let cert = dimpl::certificate::generate_self_signed_certificate()
        .expect("generate strict client cert");
    let mut client = dimpl::Dtls::new_13(config, cert, Instant::now());
    client.set_active(true);
    client
        .handle_timeout(Instant::now())
        .expect("prime strict client handshake");

    let mut out_buf = vec![0u8; 4096];
    let mut udp_buf = vec![0u8; 65536];
    let mut next_timeout = None;
    let mut connected = false;
    let mut received = None;

    drain_dtls_client_outputs(
        &mut client,
        &socket,
        &mut out_buf,
        &mut next_timeout,
        &mut connected,
        &mut received,
    )
    .await?;

    let handshake_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < handshake_deadline && !connected {
        let remaining = handshake_deadline.saturating_duration_since(Instant::now());
        let sleep_dur = next_timeout
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(200))
            .min(remaining)
            .min(Duration::from_millis(200));
        tokio::select! {
            result = socket.recv(&mut udp_buf) => {
                let len = result?;
                client.handle_packet(&udp_buf[..len])?;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                if let Some(t) = next_timeout
                    && Instant::now() >= t
                {
                    client.handle_timeout(Instant::now())?;
                    next_timeout = None;
                }
            }
        }

        drain_dtls_client_outputs(
            &mut client,
            &socket,
            &mut out_buf,
            &mut next_timeout,
            &mut connected,
            &mut received,
        )
        .await?;
    }

    if !connected {
        anyhow::bail!("strict DTLS 1.3 handshake timed out");
    }

    client.send_application_data(payload)?;
    drain_dtls_client_outputs(
        &mut client,
        &socket,
        &mut out_buf,
        &mut next_timeout,
        &mut connected,
        &mut received,
    )
    .await?;

    let reply_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < reply_deadline {
        if let Some(reply) = received.take() {
            return Ok(reply);
        }

        let remaining = reply_deadline.saturating_duration_since(Instant::now());
        let sleep_dur = next_timeout
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(200))
            .min(remaining)
            .min(Duration::from_millis(200));
        tokio::select! {
            result = socket.recv(&mut udp_buf) => {
                let len = result?;
                client.handle_packet(&udp_buf[..len])?;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                if let Some(t) = next_timeout
                    && Instant::now() >= t
                {
                    client.handle_timeout(Instant::now())?;
                    next_timeout = None;
                }
            }
        }

        drain_dtls_client_outputs(
            &mut client,
            &socket,
            &mut out_buf,
            &mut next_timeout,
            &mut connected,
            &mut received,
        )
        .await?;
    }

    anyhow::bail!("strict DTLS 1.3 echo timed out")
}

/// Raw dimpl handshake test — no wrappers, just state machines and UDP sockets.
/// This validates that dimpl itself works before testing our async wrappers.
#[tokio::test]
async fn test_dimpl_raw_handshake() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let server_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("generate server cert");
    let client_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("generate client cert");

    let config = Arc::new(
        dimpl::Config::builder()
            .use_server_cookie(false)
            .build()
            .expect("build config"),
    );

    // Bind sockets
    let server_socket = tokio::net::UdpSocket::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let server_addr = server_socket.local_addr().unwrap();

    let client_socket = tokio::net::UdpSocket::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    client_socket.connect(server_addr).await.unwrap();
    let _client_addr = client_socket.local_addr().unwrap();

    // Create state machines
    let mut server = dimpl::Dtls::new_12(config.clone(), server_cert, Instant::now());
    // The server needs handle_timeout called to initialize its random/state
    let _ = server.handle_timeout(Instant::now());
    let mut client = dimpl::Dtls::new_auto(config, client_cert, Instant::now());
    client.set_active(true);

    let mut buf = vec![0u8; 4096];
    let mut udp_buf = vec![0u8; 65536];

    // ---- Client: produce ClientHello ----
    let mut client_timeout = None;
    loop {
        match client.poll_output(&mut buf) {
            dimpl::Output::Packet(data) => {
                eprintln!("[CLIENT] -> Packet {} bytes", data.len());
                client_socket.send(data).await.unwrap();
            }
            dimpl::Output::Timeout(t) => {
                eprintln!(
                    "[CLIENT] Timeout at +{:?}",
                    t.duration_since(Instant::now())
                );
                client_timeout = Some(t);
                break; // Timeout signals "no more outputs right now"
            }
            _ => break,
        }
    }

    // ---- Handshake loop ----
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client_connected = false;
    let mut server_connected = false;

    while Instant::now() < deadline && !(client_connected && server_connected) {
        // Server: try to recv
        if let Ok(Ok((len, from))) = tokio::time::timeout(
            Duration::from_millis(200),
            server_socket.recv_from(&mut udp_buf),
        )
        .await
        {
            eprintln!("[SERVER] <- Recv {} bytes from {}", len, from);
            match server.handle_packet(&udp_buf[..len]) {
                Ok(()) => {}
                Err(e) => {
                    eprintln!("[SERVER] handle_packet ERROR: {}", e);
                }
            }
            // Drain server outputs — after Connected, skip one Timeout then
            // drain more to capture final flight packets (CCS + Finished).
            let mut saw_connected = false;
            let mut skipped_timeout = false;
            for drain_round in 0..128 {
                match server.poll_output(&mut buf) {
                    dimpl::Output::Packet(data) => {
                        eprintln!(
                            "[SERVER] -> Packet {} bytes to {} (drain {})",
                            data.len(),
                            from,
                            drain_round
                        );
                        server_socket.send_to(data, from).await.unwrap();
                    }
                    dimpl::Output::Connected => {
                        eprintln!("[SERVER] CONNECTED! (drain {})", drain_round);
                        server_connected = true;
                        saw_connected = true;
                    }
                    dimpl::Output::PeerCert(der) => {
                        eprintln!(
                            "[SERVER] PeerCert {} bytes (drain {})",
                            der.len(),
                            drain_round
                        );
                    }
                    dimpl::Output::PeerCertChain(chain) => {
                        eprintln!(
                            "[SERVER] PeerCertChain {} entries (drain {})",
                            chain.len(),
                            drain_round
                        );
                    }
                    dimpl::Output::Timeout(t) => {
                        eprintln!(
                            "[SERVER] Timeout +{:?} (drain {}, saw_connected={}, skipped={})",
                            t.duration_since(Instant::now()),
                            drain_round,
                            saw_connected,
                            skipped_timeout
                        );
                        if saw_connected && !skipped_timeout {
                            skipped_timeout = true;
                            continue;
                        }
                        break;
                    }
                    dimpl::Output::ApplicationData(_) => {}
                    dimpl::Output::KeyingMaterial(_, _) => {
                        eprintln!("[SERVER] KeyingMaterial (drain {})", drain_round);
                    }
                    _ => {
                        eprintln!("[SERVER] Unknown output (drain {})", drain_round);
                    }
                }
            }
        }

        // Client: try to recv
        match tokio::time::timeout(Duration::from_millis(200), client_socket.recv(&mut udp_buf))
            .await
        {
            Ok(Ok(len)) => {
                eprintln!("[CLIENT] <- Recv {} bytes", len);
                match client.handle_packet(&udp_buf[..len]) {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("[CLIENT] handle_packet ERROR: {}", e);
                    }
                }
                // Drain client outputs
                loop {
                    match client.poll_output(&mut buf) {
                        dimpl::Output::Packet(data) => {
                            eprintln!("[CLIENT] -> Packet {} bytes", data.len());
                            client_socket.send(data).await.unwrap();
                        }
                        dimpl::Output::Connected => {
                            eprintln!("[CLIENT] CONNECTED!");
                            client_connected = true;
                        }
                        dimpl::Output::PeerCert(der) => {
                            eprintln!("[CLIENT] PeerCert {} bytes", der.len());
                        }
                        dimpl::Output::PeerCertChain(chain) => {
                            eprintln!("[CLIENT] PeerCertChain {} entries", chain.len());
                        }
                        dimpl::Output::Timeout(t) => {
                            eprintln!("[CLIENT] Timeout +{:?}", t.duration_since(Instant::now()));
                            client_timeout = Some(t);
                            break;
                        }
                        _ => break,
                    }
                }
            }
            _ => {
                // Check client retransmit timer
                if let Some(t) = client_timeout
                    && Instant::now() >= t
                {
                    eprintln!("[CLIENT] handle_timeout");
                    let _ = client.handle_timeout(Instant::now());
                    client_timeout = None;
                    loop {
                        match client.poll_output(&mut buf) {
                            dimpl::Output::Packet(data) => {
                                eprintln!("[CLIENT] -> Retransmit {} bytes", data.len());
                                client_socket.send(data).await.unwrap();
                            }
                            dimpl::Output::Timeout(t) => {
                                client_timeout = Some(t);
                                break;
                            }
                            _ => break,
                        }
                    }
                }
            }
        }
    }

    assert!(client_connected, "Client should have connected");
    assert!(server_connected, "Server should have connected");

    // ---- Test application data ----
    client.send_application_data(b"hello").unwrap();
    // Drain client -> send encrypted packet
    while let dimpl::Output::Packet(data) = client.poll_output(&mut buf) {
        client_socket.send(data).await.unwrap();
    }

    // Server: recv encrypted, get app data
    let (len, _) = server_socket.recv_from(&mut udp_buf).await.unwrap();
    server.handle_packet(&udp_buf[..len]).unwrap();
    let mut received = Vec::new();
    while let dimpl::Output::ApplicationData(data) = server.poll_output(&mut buf) {
        received.extend_from_slice(data);
    }
    assert_eq!(received, b"hello", "Server should receive app data");
    eprintln!("Application data exchange OK!");
}

/// Test the async DtlsConnection + DtlsServer wrappers.
#[tokio::test]
async fn test_dtls_client_server_handshake_and_echo() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let server_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("generate server cert");

    let server_addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server_config = dimpl::Config::builder()
        .build()
        .expect("build server config");
    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: Arc::new(server_config),
        certificate: server_cert.into(),
        client_cert_verifier: None,
        client_trust: None,
    };

    let server = Arc::new(
        bind_dtls(server_addr, frontend_config)
            .await
            .expect("bind server"),
    );
    let actual_addr = server.local_addr();

    // Spawn server recv loop
    let server_runner = server.clone();
    tokio::spawn(async move {
        let _ = server_runner.run().await;
    });

    // Spawn echo handler
    let server_acceptor = server.clone();
    tokio::spawn(async move {
        while let Ok((conn, _addr)) = server_acceptor.accept().await {
            tokio::spawn(async move {
                loop {
                    match conn.recv().await {
                        Ok(data) if !data.is_empty() => {
                            if conn.send(&data).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let client_socket = tokio::net::UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind client");
    client_socket
        .connect(actual_addr)
        .await
        .expect("connect client");

    let client_config = dimpl::Config::builder()
        .build()
        .expect("build client config");
    let params = ferrum_edge::dtls::BackendDtlsParams {
        config: Arc::new(client_config),
        certificate: dimpl::certificate::generate_self_signed_certificate()
            .expect("generate client cert")
            .into(),
        server_name: None,
        server_cert_verifier: None,
        connect_timeout_ms: 10_000,
    };

    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        ferrum_edge::dtls::DtlsConnection::connect(client_socket, params),
    )
    .await
    .expect("handshake timeout")
    .expect("handshake error");

    let msg = b"Hello DTLS!";
    conn.send(msg).await.expect("send");

    let reply = tokio::time::timeout(Duration::from_secs(5), conn.recv())
        .await
        .expect("recv timeout")
        .expect("recv error");

    assert_eq!(&reply, msg, "Echo should match");

    conn.close().await;
}

/// Test using PEM-loaded certificates (same path as the gateway binary).
/// This catches issues with `build_frontend_dtls_config` and PEM parsing.
#[tokio::test]
async fn test_dtls_pem_cert_handshake() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    // Generate ECDSA P-256 cert via rcgen and write to temp PEM files
    let temp_dir = tempfile::TempDir::new().unwrap();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();

    let cert_path = temp_dir.path().join("cert.pem");
    let key_path = temp_dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();

    // Build config via the production code path
    let frontend_config = ferrum_edge::dtls::build_frontend_dtls_config(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        None,
        &[],
        None,
    )
    .expect("build frontend config");

    let server_addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = Arc::new(
        bind_dtls(server_addr, frontend_config)
            .await
            .expect("bind server"),
    );
    let actual_addr = server.local_addr();

    let server_runner = server.clone();
    tokio::spawn(async move {
        let _ = server_runner.run().await;
    });

    let server_acceptor = server.clone();
    tokio::spawn(async move {
        while let Ok((conn, _addr)) = server_acceptor.accept().await {
            tokio::spawn(async move {
                loop {
                    match conn.recv().await {
                        Ok(data) if !data.is_empty() => {
                            if conn.send(&data).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let client_socket = tokio::net::UdpSocket::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    client_socket.connect(actual_addr).await.unwrap();

    let client_config = dimpl::Config::builder().build().expect("client config");
    let params = ferrum_edge::dtls::BackendDtlsParams {
        config: Arc::new(client_config),
        certificate: dimpl::certificate::generate_self_signed_certificate()
            .unwrap()
            .into(),
        server_name: None,
        server_cert_verifier: None,
        connect_timeout_ms: 10_000,
    };

    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        ferrum_edge::dtls::DtlsConnection::connect(client_socket, params),
    )
    .await
    .expect("PEM cert handshake timeout")
    .expect("PEM cert handshake error");

    let msg = b"PEM cert test!";
    conn.send(msg).await.expect("send");

    let reply = tokio::time::timeout(Duration::from_secs(5), conn.recv())
        .await
        .expect("recv timeout")
        .expect("recv error");

    assert_eq!(&reply, msg);
    conn.close().await;
}

#[test]
fn test_dtls_loader_preserves_leaf_first_chain_and_validates_leaf_key() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let root = generate_ca("DTLS root");
    let intermediate = generate_intermediate_ca(&root, "DTLS intermediate");
    let leaf = generate_signed_cert(&intermediate, "localhost", &["localhost"]);
    let bundle = format!("{}{}", leaf.cert_pem, intermediate.cert_pem);
    let cert_path = write_pem(&temp_dir, "server-chain.pem", &bundle);
    let key_path = write_pem(&temp_dir, "server.key", &leaf.key_pem);

    let loaded = ferrum_edge::dtls::load_dtls_certificate(&cert_path, &key_path)
        .expect("load leaf-first chain");
    let leaf_der = CertificateDer::pem_slice_iter(leaf.cert_pem.as_bytes())
        .next()
        .expect("leaf PEM record")
        .expect("parse leaf");
    let intermediate_der = CertificateDer::pem_slice_iter(intermediate.cert_pem.as_bytes())
        .next()
        .expect("intermediate PEM record")
        .expect("parse intermediate");
    assert_eq!(
        loaded.certificates(),
        &[leaf_der.to_vec(), intermediate_der.to_vec()]
    );

    let reversed_path = write_pem(
        &temp_dir,
        "server-chain-reversed.pem",
        &format!("{}{}", intermediate.cert_pem, leaf.cert_pem),
    );
    let error = ferrum_edge::dtls::load_dtls_certificate(&reversed_path, &key_path)
        .expect_err("intermediate-first bundle must fail leaf/key validation");
    assert!(
        error.to_string().contains("do not form a valid pair"),
        "unexpected admission error: {error}"
    );
}

#[test]
fn test_dtls_loader_zeroizes_ferrum_managed_key_der_on_success_and_mismatch() {
    use std::sync::{Arc, Mutex};

    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let root = generate_ca("DTLS zeroize root");
    let leaf = generate_signed_cert(&root, "localhost", &["localhost"]);
    let other = generate_signed_cert(&root, "other.example", &["other.example"]);
    let cert_path = write_pem(&temp_dir, "leaf.pem", &leaf.cert_pem);
    let key_path = write_pem(&temp_dir, "leaf.key", &leaf.key_pem);
    let mismatched_key_path = write_pem(&temp_dir, "other.key", &other.key_pem);

    let key_der_len = {
        PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes())
            .expect("parse leaf key PEM")
            .secret_der()
            .len()
    };
    assert!(key_der_len > 0, "expected non-empty leaf key DER");

    let success_observations = Arc::new(Mutex::new(Vec::new()));
    let success_hook = {
        let observations = Arc::clone(&success_observations);
        move |zeroized: &[u8]| {
            observations
                .lock()
                .expect("lock success zeroization observations")
                .push(zeroized.to_vec());
        }
    };
    let loaded =
        ferrum_edge::_test_support::load_dtls_certificate_with_rustls_key_drop_hook_for_test(
            &cert_path,
            &key_path,
            success_hook,
        )
        .expect("successful load must still admit a matching leaf/key pair");
    assert_eq!(loaded.certificates().len(), 1);
    {
        let observations = success_observations
            .lock()
            .expect("lock success zeroization observations");
        assert_eq!(
            observations.len(),
            1,
            "success path must zeroize the Ferrum-managed rustls DER owner exactly once"
        );
        assert_eq!(observations[0].len(), key_der_len);
        assert!(
            observations[0].iter().all(|byte| *byte == 0),
            "success-path drop hook must observe only zeroized private-key storage"
        );
    }
    drop(loaded);

    let mismatch_observations = Arc::new(Mutex::new(Vec::new()));
    let mismatch_hook = {
        let observations = Arc::clone(&mismatch_observations);
        move |zeroized: &[u8]| {
            observations
                .lock()
                .expect("lock mismatch zeroization observations")
                .push(zeroized.to_vec());
        }
    };
    let error =
        ferrum_edge::_test_support::load_dtls_certificate_with_rustls_key_drop_hook_for_test(
            &cert_path,
            &mismatched_key_path,
            mismatch_hook,
        )
        .expect_err("mismatched leaf/key pair must fail closed");
    assert!(
        error.to_string().contains("do not form a valid pair"),
        "unexpected mismatch error: {error}"
    );
    let mismatched_key_der_len = {
        PrivateKeyDer::from_pem_slice(other.key_pem.as_bytes())
            .expect("parse mismatched key PEM")
            .secret_der()
            .len()
    };
    {
        let observations = mismatch_observations
            .lock()
            .expect("lock mismatch zeroization observations");
        assert_eq!(
            observations.len(),
            1,
            "mismatch path must zeroize the Ferrum-managed rustls DER owner exactly once"
        );
        assert_eq!(observations[0].len(), mismatched_key_der_len);
        assert!(
            observations[0].iter().all(|byte| *byte == 0),
            "mismatch-path drop hook must observe only zeroized private-key storage"
        );
    }
}

#[tokio::test]
async fn test_dtls_server_transmits_intermediate_to_root_only_client() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let root = generate_ca("DTLS root");
    let intermediate = generate_intermediate_ca(&root, "DTLS intermediate");
    let leaf = generate_signed_cert(&intermediate, "localhost", &["localhost"]);
    let cert_path = write_pem(
        &temp_dir,
        "server-chain.pem",
        &format!("{}{}", leaf.cert_pem, intermediate.cert_pem),
    );
    let key_path = write_pem(&temp_dir, "server.key", &leaf.key_pem);
    let root_path = write_pem(&temp_dir, "root.pem", &root.cert_pem);
    let frontend_config =
        ferrum_edge::dtls::build_frontend_dtls_config(&cert_path, &key_path, None, &[], None)
            .expect("build chained frontend");
    let server = Arc::new(
        bind_dtls(
            "127.0.0.1:0".parse().expect("server bind address"),
            frontend_config,
        )
        .await
        .expect("bind chained server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    tokio::spawn(async move {
        let _ = server_runner.run().await;
    });
    let server_acceptor = server.clone();
    tokio::spawn(async move {
        if let Ok((conn, _)) = server_acceptor.accept().await
            && let Ok(payload) = conn.recv().await
        {
            let _ = conn.send(&payload).await;
        }
    });

    let client_socket = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind client");
    client_socket
        .connect(server_addr)
        .await
        .expect("connect client");
    let proxy = build_dtls_proxy("localhost", server_addr.port(), Some(root_path));
    let params = ferrum_edge::dtls::build_backend_dtls_config(
        &proxy,
        "localhost",
        false,
        &Arc::new(Vec::new()),
        None,
        None,
    )
    .expect("build root-only client config");
    let connection = tokio::time::timeout(
        Duration::from_secs(10),
        ferrum_edge::dtls::DtlsConnection::connect(client_socket, params),
    )
    .await
    .expect("chain handshake timeout")
    .expect("chain handshake must verify through transmitted intermediate");

    connection.send(b"chain-ok").await.expect("send payload");
    let echoed = tokio::time::timeout(Duration::from_secs(5), connection.recv())
        .await
        .expect("echo timeout")
        .expect("receive echo");
    assert_eq!(echoed, b"chain-ok");
}

#[tokio::test]
async fn test_frontend_dtls_config_disables_client_auth_without_ca() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let temp_dir = tempfile::TempDir::new().unwrap();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();

    let cert_path = temp_dir.path().join("cert.pem");
    let key_path = temp_dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();

    let frontend_config = ferrum_edge::dtls::build_frontend_dtls_config(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        None,
        &[],
        None,
    )
    .expect("build frontend config");

    assert!(
        !frontend_config.dimpl_config.require_client_certificate(),
        "frontend DTLS should not require client certs when no DTLS client CA is configured"
    );
    assert!(
        frontend_config.client_cert_verifier.is_none(),
        "frontend DTLS should not build a client verifier when no DTLS client CA is configured"
    );
}

#[tokio::test]
async fn test_dtls_server_accepts_strict_dtls13_client() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let server_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("generate server cert");
    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: Arc::new(
            dimpl::Config::builder()
                .use_server_cookie(false)
                .build()
                .expect("build frontend config"),
        ),
        certificate: server_cert.into(),
        client_cert_verifier: None,
        client_trust: None,
    };

    let server = Arc::new(
        bind_dtls("127.0.0.1:0".parse().unwrap(), frontend_config)
            .await
            .expect("bind server"),
    );
    let server_addr = server.local_addr();

    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    let server_acceptor = server.clone();
    let accept_task = tokio::spawn(async move {
        let (conn, _) = server_acceptor
            .accept()
            .await
            .expect("accept strict client");
        let data = conn.recv().await.expect("recv strict client data");
        assert_eq!(data, b"strict-dtls13");
        conn.send(&data).await.expect("echo strict client data");
    });

    let reply = strict_dtls13_round_trip(server_addr, b"strict-dtls13")
        .await
        .expect("strict DTLS 1.3 round trip");
    assert_eq!(reply, b"strict-dtls13");

    server.close().await;
    tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .expect("accept task timeout")
        .expect("accept task join");
    let _ = tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("run task timeout")
        .expect("run task join");
}

/// Pump one raw dimpl client until `done` holds or `budget` expires.
async fn pump_dtls_client_until(
    client: &mut dimpl::Dtls,
    socket: &UdpSocket,
    connected: &mut bool,
    received: &mut Option<Vec<u8>>,
    budget: Duration,
    done: fn(bool, &Option<Vec<u8>>) -> bool,
) -> Result<(), anyhow::Error> {
    let mut out_buf = vec![0u8; 4096];
    let mut udp_buf = vec![0u8; 65536];
    let mut next_timeout = None;
    drain_dtls_client_outputs(
        client,
        socket,
        &mut out_buf,
        &mut next_timeout,
        connected,
        received,
    )
    .await?;
    let deadline = Instant::now() + budget;
    while !done(*connected, received) {
        if Instant::now() >= deadline {
            anyhow::bail!("DTLS client did not reach the expected state in time");
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let sleep_dur = next_timeout
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(100))
            .min(remaining)
            .min(Duration::from_millis(100));
        tokio::select! {
            result = socket.recv(&mut udp_buf) => {
                let len = result?;
                client.handle_packet(&udp_buf[..len])?;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                if let Some(t) = next_timeout
                    && Instant::now() >= t
                {
                    client.handle_timeout(Instant::now())?;
                    next_timeout = None;
                }
            }
        }
        drain_dtls_client_outputs(
            client,
            socket,
            &mut out_buf,
            &mut next_timeout,
            connected,
            received,
        )
        .await?;
    }
    Ok(())
}

/// GHSA-7464-frfx-85p6: the frontend listener matches datagrams to sessions
/// by source address only, so a malformed datagram carrying an established
/// client's address (here: sent from the client's own socket) must be
/// dropped, not end the session. Covers DTLS 1.2 and DTLS 1.3.
#[tokio::test]
async fn test_frontend_dtls_session_survives_malformed_datagrams_from_its_peer() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: Arc::new(
            dimpl::Config::builder()
                .use_server_cookie(false)
                .build()
                .expect("build frontend config"),
        ),
        certificate: dimpl::certificate::generate_self_signed_certificate()
            .expect("generate server cert")
            .into(),
        client_cert_verifier: None,
        client_trust: None,
    };
    let server = Arc::new(
        bind_dtls("127.0.0.1:0".parse().unwrap(), frontend_config)
            .await
            .expect("bind server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    tokio::spawn(async move {
        let _ = server_runner.run().await;
    });
    let server_acceptor = server.clone();
    tokio::spawn(async move {
        while let Ok((conn, _addr)) = server_acceptor.accept().await {
            tokio::spawn(async move {
                while let Ok(data) = conn.recv().await {
                    if data.is_empty() || conn.send(&data).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Truncated record headers (plaintext and DTLS 1.3 unified) for both
    // versions, plus, for DTLS 1.2, a well-formed epoch-1 application-data
    // record with a fresh sequence number whose body cannot authenticate.
    let truncated: [&[u8]; 3] = [&[0x00], &[0x2c], &[0x17, 0xfe, 0xfd]];
    let mut bad_tag = vec![
        0x17, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x20,
    ];
    bad_tag.extend_from_slice(&[0xa5; 32]);

    // Plaintext records: the peer has protected everything since its handshake, so
    // the engine ignores them. More ChangeCipherSpec records than its receive queue
    // holds, a fatal alert, a close_notify and application data.
    let plaintext_record = |content_type: u8, sequence: u8, body: &[u8]| {
        let mut record = vec![content_type, 0xfe, 0xfd, 0, 0];
        record.extend_from_slice(&[0, 0, 0, 0, 0x40, sequence]);
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(body);
        record
    };
    let mut plaintext: Vec<Vec<u8>> = (0..40)
        .map(|sequence| plaintext_record(0x14, sequence, &[1]))
        .collect();
    plaintext.push(plaintext_record(0x15, 40, &[2, 40]));
    plaintext.push(plaintext_record(0x15, 41, &[1, 0]));
    plaintext.push(plaintext_record(0x17, 42, b"plaintext"));

    for dtls13 in [false, true] {
        let label = if dtls13 { "DTLS 1.3" } else { "DTLS 1.2" };
        let socket = UdpSocket::bind_test("127.0.0.1:0")
            .await
            .expect("bind client");
        socket.connect(server_addr).await.expect("connect client");
        let config = Arc::new(
            dimpl::Config::builder()
                .use_server_cookie(false)
                .build()
                .expect("build client config"),
        );
        let certificate =
            dimpl::certificate::generate_self_signed_certificate().expect("generate client cert");
        let mut client = if dtls13 {
            dimpl::Dtls::new_13(config, certificate, Instant::now())
        } else {
            dimpl::Dtls::new_12(config, certificate, Instant::now())
        };
        client.set_active(true);
        client
            .handle_timeout(Instant::now())
            .expect("prime client handshake");

        let mut connected = false;
        let mut received = None;
        pump_dtls_client_until(
            &mut client,
            &socket,
            &mut connected,
            &mut received,
            Duration::from_secs(10),
            |connected, _| connected,
        )
        .await
        .unwrap_or_else(|error| panic!("{label} handshake: {error}"));

        for (round, payload) in [&b"before junk"[..], &b"after junk"[..]].iter().enumerate() {
            if round == 1 {
                for datagram in truncated {
                    socket.send(datagram).await.expect("send junk datagram");
                }
                if !dtls13 {
                    socket.send(&bad_tag).await.expect("send junk datagram");
                    // Shorter than the explicit nonce and tag of its protection.
                    let mut short = bad_tag[..17].to_vec();
                    short[12] = 4;
                    socket.send(&short).await.expect("send junk datagram");
                }
                for datagram in &plaintext {
                    socket.send(datagram).await.expect("send junk datagram");
                }
            }
            client
                .send_application_data(payload)
                .expect("send application data");
            pump_dtls_client_until(
                &mut client,
                &socket,
                &mut connected,
                &mut received,
                Duration::from_secs(5),
                |_, received| received.is_some(),
            )
            .await
            .unwrap_or_else(|error| panic!("{label} echo {round}: {error}"));
            assert_eq!(
                received.take().as_deref(),
                Some(*payload),
                "{label}: the session must still echo after malformed datagrams"
            );
        }
    }

    server.close().await;
}

/// A frontend listener that asks for no client certificate, and the engine
/// configuration it shares with its clients.
async fn start_anonymous_frontend() -> (Arc<ferrum_edge::dtls::DtlsServer>, Arc<dimpl::Config>) {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let config = Arc::new(
        dimpl::Config::builder()
            .use_server_cookie(false)
            .build()
            .expect("build config"),
    );
    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: config.clone(),
        certificate: self_signed_dtls_certificate().into(),
        client_cert_verifier: None,
        client_trust: None,
    };
    let server = Arc::new(
        bind_dtls("127.0.0.1:0".parse().unwrap(), frontend_config)
            .await
            .expect("bind server"),
    );
    let server_runner = server.clone();
    tokio::spawn(async move {
        let _ = server_runner.run().await;
    });
    (server, config)
}

fn self_signed_dtls_certificate() -> dimpl::DtlsCertificate {
    dimpl::certificate::generate_self_signed_certificate().expect("generate certificate")
}

/// A raw client whose handshake with `server` is complete, and its session.
async fn connect_raw_dtls_client(
    server: &ferrum_edge::dtls::DtlsServer,
    config: &Arc<dimpl::Config>,
    dtls13: bool,
    label: &str,
) -> (dimpl::Dtls, UdpSocket, ferrum_edge::dtls::DtlsServerConn) {
    let socket = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind client");
    socket
        .connect(server.local_addr())
        .await
        .expect("connect client");
    let certificate = self_signed_dtls_certificate();
    let mut client = if dtls13 {
        dimpl::Dtls::new_13(config.clone(), certificate, Instant::now())
    } else {
        dimpl::Dtls::new_12(config.clone(), certificate, Instant::now())
    };
    client.set_active(true);
    client
        .handle_timeout(Instant::now())
        .expect("prime client handshake");
    pump_dtls_client_until(
        &mut client,
        &socket,
        &mut false,
        &mut None,
        Duration::from_secs(10),
        |connected, _| connected,
    )
    .await
    .unwrap_or_else(|error| panic!("{label} handshake: {error}"));
    let (session, _) = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .unwrap_or_else(|_| panic!("{label}: the session was not accepted"))
        .expect("accept the session");
    (client, socket, session)
}

/// The datagram in which `engine` sends `payload`.
fn seal_dtls_datagram(engine: &mut dimpl::Dtls, payload: &[u8]) -> Vec<u8> {
    engine
        .send_application_data(payload)
        .expect("send application data");
    let mut out_buf = vec![0u8; 16_384 + 64];
    let mut sealed = Vec::new();
    loop {
        match engine.poll_output(&mut out_buf) {
            dimpl::Output::Packet(packet) => sealed.push(packet.to_vec()),
            dimpl::Output::Timeout(_) => break,
            _ => {}
        }
    }
    assert_eq!(sealed.len(), 1, "one datagram");
    sealed.remove(0)
}

/// Everything one datagram brings is handled at once, also behind its first
/// application record. The rest would otherwise wait for the next event of the
/// session, which can be the peer's retransmission.
#[tokio::test]
async fn test_frontend_dtls_handles_every_record_of_a_datagram_at_once() {
    let (server, config) = start_anonymous_frontend().await;
    for dtls13 in [false, true] {
        let label = if dtls13 { "DTLS 1.3" } else { "DTLS 1.2" };
        let (mut client, socket, session) =
            connect_raw_dtls_client(&server, &config, dtls13, label).await;

        let mut datagram = Vec::new();
        for payload in [&b"one"[..], b"two", b"three"] {
            datagram.extend(seal_dtls_datagram(&mut client, payload));
        }
        socket.send(&datagram).await.expect("send");
        for expected in [&b"one"[..], b"two", b"three"] {
            let received = tokio::time::timeout(Duration::from_secs(5), session.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: a record stayed in the engine"))
                .expect("receive");
            assert_eq!(received, expected, "{label}");
        }
        session.close().await;
    }
    server.close().await;
}

/// A backend may speak first, and its greeting can overtake its last handshake
/// flight. Whoever reads the new connection must get it.
#[tokio::test]
async fn test_backend_dtls_greeting_that_overtakes_the_last_flight_is_delivered() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let backend = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_addr = backend.local_addr().expect("backend addr");
    let backend_task = tokio::spawn(async move {
        let config = dimpl::Config::builder()
            .use_server_cookie(false)
            .build()
            .expect("backend config");
        let mut engine = dimpl::Dtls::new_12(
            Arc::new(config),
            self_signed_dtls_certificate(),
            Instant::now(),
        );
        let mut out_buf = vec![0u8; 16_384 + 64];
        let mut datagram = [0u8; 4096];
        loop {
            let (len, peer) = backend.recv_from(&mut datagram).await.expect("receive");
            engine
                .handle_packet(&datagram[..len])
                .expect("handle the client's flight");
            let mut connected = false;
            let mut skipped_timeout = false;
            let mut flight = Vec::new();
            loop {
                match engine.poll_output(&mut out_buf) {
                    dimpl::Output::Packet(packet) => flight.push(packet.to_vec()),
                    dimpl::Output::Connected => connected = true,
                    // One can come between `Connected` and the last flight.
                    dimpl::Output::Timeout(_) if connected && !skipped_timeout => {
                        skipped_timeout = true;
                    }
                    dimpl::Output::Timeout(_) => break,
                    _ => {}
                }
            }
            if connected {
                flight.insert(0, seal_dtls_datagram(&mut engine, b"greeting"));
            }
            for packet in &flight {
                backend.send_to(packet, peer).await.expect("send");
            }
        }
    });

    let socket = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind client");
    socket.connect(backend_addr).await.expect("connect");
    let params = ferrum_edge::dtls::BackendDtlsParams {
        config: Arc::new(dimpl::Config::builder().build().expect("client config")),
        certificate: self_signed_dtls_certificate().into(),
        server_name: None,
        server_cert_verifier: None,
        connect_timeout_ms: 10_000,
    };
    let connection = ferrum_edge::dtls::DtlsConnection::connect(socket, params)
        .await
        .expect("handshake with the backend");
    let greeting = tokio::time::timeout(Duration::from_secs(5), connection.recv())
        .await
        .expect("the greeting was lost")
        .expect("receive");
    assert_eq!(greeting, b"greeting");
    backend_task.abort();
}

/// How the gateway ends a session.
#[derive(Clone, Copy, Debug)]
enum SessionEnd {
    Closed,
    /// With more unread data than the session keeps for a reader that is busy, so
    /// that its driver waits for room.
    ClosedWithUnreadData,
    DroppedWithUnreadData,
}

/// When the gateway ends a session, for example because its target is gone, the
/// client gets a `close_notify`. It would otherwise go on sending into the session
/// until its own timeout.
#[tokio::test]
async fn test_frontend_dtls_client_is_told_when_the_gateway_ends_its_session() {
    let (server, config) = start_anonymous_frontend().await;

    for (dtls13, end) in [false, true].into_iter().flat_map(|dtls13| {
        [
            SessionEnd::Closed,
            SessionEnd::ClosedWithUnreadData,
            SessionEnd::DroppedWithUnreadData,
        ]
        .map(|end| (dtls13, end))
    }) {
        let label = format!("{}, {end:?}", if dtls13 { "DTLS 1.3" } else { "DTLS 1.2" });
        let (mut client, socket, session) =
            connect_raw_dtls_client(&server, &config, dtls13, &label).await;
        if !matches!(end, SessionEnd::Closed) {
            for _ in 0..300 {
                let datagram = seal_dtls_datagram(&mut client, b"unread");
                socket.send(&datagram).await.expect("send");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        let _still_held = if matches!(end, SessionEnd::DroppedWithUnreadData) {
            drop(session);
            None
        } else {
            session.close().await;
            Some(session)
        };

        let mut out_buf = vec![0u8; 16_384 + 64];
        let mut datagram = [0u8; 2048];
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let len = socket.recv(&mut datagram).await.expect("receive");
                client
                    .handle_packet(&datagram[..len])
                    .expect("handle the datagram");
                loop {
                    match client.poll_output(&mut out_buf) {
                        dimpl::Output::CloseNotify => return,
                        dimpl::Output::Timeout(_) => break,
                        _ => {}
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{label}: the client got no close_notify"));
    }

    server.close().await;
}

#[tokio::test]
async fn test_backend_dtls_verification_rejects_hostname_mismatch() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let temp_dir = tempfile::TempDir::new().unwrap();
    let ca = generate_ca("Ferrum Test DTLS CA");
    let server_cert = generate_signed_cert(&ca, "localhost", &["localhost"]);

    let cert_path = write_pem(&temp_dir, "server-cert.pem", &server_cert.cert_pem);
    let key_path = write_pem(&temp_dir, "server-key.pem", &server_cert.key_pem);
    let ca_path = write_pem(&temp_dir, "ca.pem", &ca.cert_pem);

    let frontend_config =
        ferrum_edge::dtls::build_frontend_dtls_config(&cert_path, &key_path, None, &[], None)
            .expect("build frontend config");
    let server = Arc::new(
        bind_dtls("127.0.0.1:0".parse().unwrap(), frontend_config)
            .await
            .expect("bind server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    let client_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
    client_socket.connect(server_addr).await.unwrap();

    let proxy = build_dtls_proxy("wrong.example", server_addr.port(), Some(ca_path));
    let params = ferrum_edge::dtls::build_backend_dtls_config(
        &proxy,
        &proxy.backend_host,
        false,
        &std::sync::Arc::new(Vec::new()),
        None,
        None,
    )
    .unwrap();
    let err = match ferrum_edge::dtls::DtlsConnection::connect(client_socket, params).await {
        Ok(_) => panic!("hostname mismatch should fail DTLS verification"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("verification"),
        "expected verification error, got: {}",
        err
    );

    server.close().await;
    let _ = run_task.await.expect("run task join");
}

#[tokio::test]
async fn test_dtls_server_close_releases_socket() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let server_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("generate server cert");
    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: Arc::new(dimpl::Config::builder().build().expect("build config")),
        certificate: server_cert.into(),
        client_cert_verifier: None,
        client_trust: None,
    };

    let server = Arc::new(
        bind_dtls("127.0.0.1:0".parse().unwrap(), frontend_config)
            .await
            .expect("bind server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    server.close().await;
    let _ = run_task.await.expect("run task join");
    drop(server);

    let rebound = UdpSocket::bind_test(server_addr)
        .await
        .expect("server close should release UDP socket");
    drop(rebound);
}

struct Dtls12ClientOutcome {
    /// Whether the client itself observed `Output::Connected` — whether the
    /// server's final flight reached it and the handshake actually completed.
    connected: bool,
    echo: Option<Vec<u8>>,
    /// Why the raw client stopped processing records, if it did. A refused
    /// handshake may produce a fatal alert or an unreadable epoch-1 record;
    /// neither is a transport failure of the test driver. An accepted control
    /// that never reaches `Connected` must still surface this so a silent
    /// `handle_packet` error cannot be mistaken for a timeout.
    transport_error: Option<String>,
    /// How many datagrams this client received from the server. Without it, a
    /// listener that never answered and a listener that answered and then went
    /// silent are indistinguishable in the failure message: both are
    /// `connected == false, transport_error == None`.
    server_datagrams: usize,
}

/// Drive a raw dimpl **DTLS 1.2** client presenting `certificate`.
///
/// The version is pinned deliberately. In DTLS 1.3 the server's Finished belongs
/// to a flight sent before the client's certificate is even seen, so no server
/// behaviour can leave that handshake incomplete; DTLS 1.2 is the version whose
/// final flight follows client authentication, and it is the version the hosted
/// NodeWaypoint probe pins with `openssl s_client -dtls1_2`. `Dtls::new_auto`
/// would negotiate 1.3 against Ferrum's auto-sensing server and prove nothing.
///
/// A refused handshake is expected to yield either nothing at all or a record
/// this client cannot process. Neither is a transport failure of the assertion:
/// only `connected` answers the question being asked. `transport_error` is
/// recorded so a later accepted control that stalls is diagnosable.
async fn dtls12_client_handshake(
    server_addr: std::net::SocketAddr,
    certificate: dimpl::DtlsCertificateChain,
    budget: Duration,
    payload: Option<&[u8]>,
) -> Result<Dtls12ClientOutcome, anyhow::Error> {
    let socket = UdpSocket::bind_test("127.0.0.1:0").await?;
    socket.connect(server_addr).await?;
    dtls12_client_handshake_on(socket, certificate, budget, payload).await
}

/// Same driver as [`dtls12_client_handshake`], on a caller-owned connected
/// socket. The refusal test reserves the accepted client's UDP port before the
/// withdrawn peer starts so a leftover demux entry at a recycled ephemeral
/// port cannot swallow the positive control.
async fn dtls12_client_handshake_on(
    socket: UdpSocket,
    certificate: dimpl::DtlsCertificateChain,
    budget: Duration,
    payload: Option<&[u8]>,
) -> Result<Dtls12ClientOutcome, anyhow::Error> {
    // `use_server_cookie` is a SERVER-side knob (`dimpl::dtls12::server` /
    // `dtls13::server` are its only readers), so setting it here never changed
    // this client and only obscured which side of the fixture owned the cookie
    // exchange. The client drives whatever the listener asks for, exactly as
    // `openssl s_client -dtls1_2` does in the hosted NodeWaypoint probe.
    let config = Arc::new(
        dimpl::Config::builder()
            .build()
            .expect("build DTLS 1.2 client config"),
    );
    let mut client = dimpl::Dtls::new_12(config, certificate, Instant::now());
    client.set_active(true);
    client.handle_timeout(Instant::now())?;

    let mut out_buf = vec![0u8; 4096];
    let mut udp_buf = vec![0u8; 65536];
    let mut next_timeout = None;
    let mut connected = false;
    let mut received = None;
    let mut server_datagrams = 0usize;

    drain_dtls_client_outputs(
        &mut client,
        &socket,
        &mut out_buf,
        &mut next_timeout,
        &mut connected,
        &mut received,
    )
    .await?;

    let handshake_deadline = Instant::now() + budget;
    let mut transport_ended = false;
    let mut transport_error = None;
    while Instant::now() < handshake_deadline && !connected && !transport_ended {
        let remaining = handshake_deadline.saturating_duration_since(Instant::now());
        let sleep_dur = next_timeout
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(100))
            .min(remaining)
            .min(Duration::from_millis(100));
        tokio::select! {
            result = socket.recv(&mut udp_buf) => {
                let len = result?;
                server_datagrams += 1;
                if let Err(e) = client.handle_packet(&udp_buf[..len]) {
                    transport_error = Some(e.to_string());
                    transport_ended = true;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                if let Some(t) = next_timeout
                    && Instant::now() >= t
                {
                    if let Err(e) = client.handle_timeout(Instant::now()) {
                        transport_error = Some(e.to_string());
                        transport_ended = true;
                    }
                    next_timeout = None;
                }
            }
        }

        drain_dtls_client_outputs(
            &mut client,
            &socket,
            &mut out_buf,
            &mut next_timeout,
            &mut connected,
            &mut received,
        )
        .await?;
    }

    if !connected {
        return Ok(Dtls12ClientOutcome {
            connected: false,
            echo: None,
            transport_error,
            server_datagrams,
        });
    }

    let Some(payload) = payload else {
        return Ok(Dtls12ClientOutcome {
            connected: true,
            echo: None,
            transport_error: None,
            server_datagrams,
        });
    };

    client.send_application_data(payload)?;
    drain_dtls_client_outputs(
        &mut client,
        &socket,
        &mut out_buf,
        &mut next_timeout,
        &mut connected,
        &mut received,
    )
    .await?;

    let echo_deadline = Instant::now() + budget;
    while Instant::now() < echo_deadline && received.is_none() {
        let remaining = echo_deadline.saturating_duration_since(Instant::now());
        let sleep_dur = next_timeout
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(100))
            .min(remaining)
            .min(Duration::from_millis(100));
        tokio::select! {
            result = socket.recv(&mut udp_buf) => {
                let len = result?;
                server_datagrams += 1;
                client.handle_packet(&udp_buf[..len])?;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                if let Some(t) = next_timeout
                    && Instant::now() >= t
                {
                    client.handle_timeout(Instant::now())?;
                    next_timeout = None;
                }
            }
        }

        drain_dtls_client_outputs(
            &mut client,
            &socket,
            &mut out_buf,
            &mut next_timeout,
            &mut connected,
            &mut received,
        )
        .await?;
    }

    Ok(Dtls12ClientOutcome {
        connected: true,
        echo: received,
        transport_error: None,
        server_datagrams,
    })
}

/// Frontend DTLS mTLS must fail closed at the **protocol** boundary (issue #3857).
///
/// dimpl's DTLS 1.2 server queues its ChangeCipherSpec+Finished flight and only
/// then pushes `Connected` onto the local-event queue `poll_output` pops first,
/// so at the refusal site that flight exists but is unsent. A refusal that drains
/// `poll_output` onto the socket therefore delivers it, and the peer reports a
/// COMPLETED handshake (`SSL_is_init_finished`) before the alert queued behind it
/// lands — an unauthenticated peer observing an established DTLS session, whatever
/// the gateway does with it afterwards. This drives real sockets and asserts on
/// the CLIENT's own view: a refused chain must never see `Output::Connected` and
/// must never be delivered through `accept()`, while a certificate from the
/// currently accepted CA must still complete and relay.
#[tokio::test]
async fn test_frontend_dtls_refuses_untrusted_client_without_completing_the_handshake() {
    // The session driver deliberately records packet-processing failures at
    // TRACE because malformed datagrams are hostile input in production. Keep
    // this integration test diagnosable in hosted CI without raising the
    // production log level or turning transient infrastructure failures into
    // blind reruns.
    let _ = tracing_subscriber::fmt()
        .with_env_filter("ferrum_edge::dtls=trace,dimpl=trace")
        .with_test_writer()
        .try_init();

    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let accepted_ca = generate_ca("DTLS accepted client CA");
    let withdrawn_ca = generate_ca("DTLS withdrawn client CA");
    let accepted_client = generate_client_auth_cert(&accepted_ca, "accepted-client", &["client-a"]);
    let withdrawn_client =
        generate_client_auth_cert(&withdrawn_ca, "withdrawn-client", &["client-b"]);
    let accepted_chain = ferrum_edge::dtls::load_dtls_certificate(
        &write_pem(&temp_dir, "accepted-client.pem", &accepted_client.cert_pem),
        &write_pem(&temp_dir, "accepted-client.key", &accepted_client.key_pem),
    )
    .expect("load accepted client identity");
    let withdrawn_chain = ferrum_edge::dtls::load_dtls_certificate(
        &write_pem(
            &temp_dir,
            "withdrawn-client.pem",
            &withdrawn_client.cert_pem,
        ),
        &write_pem(&temp_dir, "withdrawn-client.key", &withdrawn_client.key_pem),
    )
    .expect("load withdrawn client identity");

    let accepted_ca_der = rustls::pki_types::CertificateDer::from(accepted_ca.cert_der.clone());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(accepted_ca_der).expect("add accepted client CA");
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .expect("build DTLS client verifier");

    let server_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("generate server cert");
    // Exactly the posture `dtls::build_frontend_dtls_config` produces for a
    // listener with a client CA: `require_client_certificate(true)` on top of
    // the builder defaults. The HelloVerifyRequest cookie exchange must NOT be
    // disabled here. It is not cosmetic — it is the only frontend DTLS server
    // configuration Ferrum ships, and it is what the hosted NodeWaypoint live
    // gate handshakes against with `openssl s_client -dtls1_2` and a current-CA
    // client certificate. Turning it off put this fixture on dimpl's
    // auto-sense DTLS 1.2 FALLBACK path in a cookie-less, certificate-
    // authenticated combination that neither Ferrum nor dimpl exercises
    // anywhere else: the accepted control then never received the server's
    // final flight, so it reported `connected == false` with no transport
    // error, and the refusal assertions above passed vacuously because a
    // listener that answers nothing also refuses everything.
    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: Arc::new(
            dimpl::Config::builder()
                .require_client_certificate(true)
                .build()
                .expect("build frontend DTLS config"),
        ),
        certificate: server_cert.into(),
        client_cert_verifier: Some(verifier),
        client_trust: None,
    };

    let server = Arc::new(
        bind_dtls(
            "127.0.0.1:0".parse().expect("server bind address"),
            frontend_config,
        )
        .await
        .expect("bind mTLS DTLS server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let acceptor_delivered = delivered.clone();
    let server_acceptor = server.clone();
    let accept_task = tokio::spawn(async move {
        while let Ok((conn, _addr)) = server_acceptor.accept().await {
            acceptor_delivered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                loop {
                    match conn.recv().await {
                        Ok(data) if !data.is_empty() => {
                            if conn.send(&data).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    // Reserve the accepted client's UDP port before the withdrawn peer starts
    // so a leftover demux session at a recycled ephemeral port cannot swallow
    // the positive-control ClientHello.
    let accepted_socket = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("reserve accepted client port");
    accepted_socket
        .connect(server_addr)
        .await
        .expect("connect accepted client");

    let refused = dtls12_client_handshake(
        server_addr,
        withdrawn_chain,
        Duration::from_secs(5),
        Some(&b"withdrawn-must-not-relay"[..]),
    )
    .await
    .expect("drive refused DTLS 1.2 client");
    assert!(
        !refused.connected,
        "a client certificate the configured verifier refuses must not complete the \
         frontend DTLS handshake"
    );
    assert!(
        refused.echo.is_none(),
        "a refused client must never receive relayed application data"
    );
    assert_eq!(
        delivered.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a refused handshake must never be delivered through accept()"
    );
    // A listener that answered nothing at all would satisfy every assertion
    // above without refusing anything. The refusal is only meaningful if this
    // peer actually reached the certificate stage, which means it received the
    // server's earlier flights first.
    assert!(
        refused.server_datagrams > 0,
        "the refused peer must have been answered up to the certificate stage; a silent \
         listener makes the refusal assertions vacuous (transport_error={:?})",
        refused.transport_error
    );

    let admitted = dtls12_client_handshake_on(
        accepted_socket,
        accepted_chain,
        Duration::from_secs(10),
        Some(&b"accepted-ca-ok"[..]),
    )
    .await
    .expect("drive accepted DTLS 1.2 client");
    assert!(
        admitted.connected,
        "a certificate from the currently accepted client CA must still complete the \
         handshake (transport_error={:?}, server_datagrams={})",
        admitted.transport_error, admitted.server_datagrams
    );
    assert_eq!(
        admitted.echo.as_deref(),
        Some(&b"accepted-ca-ok"[..]),
        "an admitted mTLS DTLS session must still relay application data"
    );
    assert_eq!(
        delivered.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly the admitted session reaches the proxy"
    );

    server.close().await;
    accept_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(5), run_task).await;
}

/// What [`strict_dtls13_client_handshake_on`] observed.
///
/// Assertion messages print [`Self::state`], never `echo`: the echoed bytes
/// are relayed application data.
struct StrictDtls13ClientOutcome {
    /// The client's own view. In DTLS 1.3 the client reports `Connected` once
    /// it has sent its Finished, before the server has judged its certificate,
    /// so this is not an admission signal for a refused peer.
    connected: bool,
    echo: Option<Vec<u8>>,
    transport_error: Option<String>,
    server_datagrams: usize,
}

impl StrictDtls13ClientOutcome {
    fn state(&self) -> String {
        format!(
            "connected={}, transport_error={:?}, server_datagrams={}",
            self.connected, self.transport_error, self.server_datagrams
        )
    }
}

/// Turn a PEM fixture into the strict client's credential type.
fn strict_dtls13_certificate(cert: &GeneratedCert) -> strict_dimpl::DtlsCertificate {
    let certificate = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes())
        .expect("parse strict client certificate PEM")
        .to_vec();
    let private_key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes())
        .expect("parse strict client key PEM")
        .secret_der()
        .to_vec();
    strict_dimpl::DtlsCertificate {
        certificate,
        private_key,
    }
}

async fn drain_strict_dtls13_outputs(
    client: &mut strict_dimpl::Dtls,
    socket: &UdpSocket,
    out_buf: &mut [u8],
    next_timeout: &mut Option<Instant>,
    connected: &mut bool,
    received: &mut Option<Vec<u8>>,
) -> Result<(), anyhow::Error> {
    let mut saw_timeout_after_connected = false;
    for _ in 0..128 {
        match client.poll_output(out_buf) {
            strict_dimpl::Output::Packet(data) => {
                socket.send(data).await?;
            }
            strict_dimpl::Output::Timeout(t) => {
                *next_timeout = Some(t);
                if *connected && !saw_timeout_after_connected {
                    saw_timeout_after_connected = true;
                    continue;
                }
                break;
            }
            strict_dimpl::Output::Connected => {
                *connected = true;
            }
            strict_dimpl::Output::ApplicationData(data) => {
                *received = Some(data.to_vec());
            }
            strict_dimpl::Output::BufferTooSmall { needed } => {
                anyhow::bail!("strict client output needs a {needed}-byte poll buffer");
            }
            _ => {}
        }
    }
    Ok(())
}

/// Drive registry dimpl 0.8.0 as a DTLS 1.3 client presenting `certificate`,
/// then send `payload` and wait for its echo.
///
/// Unlike the vendored dimpl, this client rejects a `CertificateRequest`
/// whose `certificate_authorities` list is empty, so it never reaches
/// `Connected` against a server that sends one. A record the client cannot
/// process (a refusal alert, say) ends the drive and is recorded, not returned
/// as an error, because the refused case expects exactly that.
async fn strict_dtls13_client_handshake_on(
    socket: UdpSocket,
    certificate: strict_dimpl::DtlsCertificate,
    budget: Duration,
    payload: &[u8],
) -> Result<StrictDtls13ClientOutcome, anyhow::Error> {
    let config = Arc::new(
        strict_dimpl::Config::builder()
            .build()
            .expect("build strict DTLS 1.3 client config"),
    );
    let mut client = strict_dimpl::Dtls::new_13(config, certificate, Instant::now());
    client.set_active(true);
    client.handle_timeout(Instant::now())?;

    let mut out_buf = vec![0u8; 4096];
    let mut udp_buf = vec![0u8; 65536];
    let mut next_timeout = None;
    let mut connected = false;
    let mut received = None;
    let mut server_datagrams = 0usize;
    let mut transport_error = None;
    let mut sent_payload = false;

    drain_strict_dtls13_outputs(
        &mut client,
        &socket,
        &mut out_buf,
        &mut next_timeout,
        &mut connected,
        &mut received,
    )
    .await?;

    let deadline = Instant::now() + budget;
    while Instant::now() < deadline && received.is_none() && transport_error.is_none() {
        if connected && !sent_payload {
            client.send_application_data(payload)?;
            sent_payload = true;
        } else {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let sleep_dur = next_timeout
                .map(|t| t.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_millis(100))
                .min(remaining)
                .min(Duration::from_millis(100));
            tokio::select! {
                result = socket.recv(&mut udp_buf) => {
                    let len = result?;
                    server_datagrams += 1;
                    if let Err(e) = client.handle_packet(&udp_buf[..len]) {
                        transport_error = Some(e.to_string());
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {
                    if let Some(t) = next_timeout
                        && Instant::now() >= t
                    {
                        if let Err(e) = client.handle_timeout(Instant::now()) {
                            transport_error = Some(e.to_string());
                        }
                        next_timeout = None;
                    }
                }
            }
        }

        drain_strict_dtls13_outputs(
            &mut client,
            &socket,
            &mut out_buf,
            &mut next_timeout,
            &mut connected,
            &mut received,
        )
        .await?;
    }

    Ok(StrictDtls13ClientOutcome {
        connected,
        echo: received,
        transport_error,
        server_datagrams,
    })
}

/// Drive a strict DTLS 1.3 peer the listener must refuse and require positive
/// evidence that it was judged: the client reports `Connected` only after it
/// has parsed the CertificateRequest and sent its Certificate and Finished, so
/// a refusal cannot pass because the handshake stalled earlier. Its payload
/// is sent after that, so an admitted session would have echoed it within the
/// budget.
async fn assert_strict_dtls13_peer_refused(
    server_addr: std::net::SocketAddr,
    certificate: strict_dimpl::DtlsCertificate,
    case: &str,
    delivered: &std::sync::atomic::AtomicUsize,
    delivered_before: usize,
) {
    let socket = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind refused client socket");
    socket
        .connect(server_addr)
        .await
        .expect("connect refused client");
    let refused = strict_dtls13_client_handshake_on(
        socket,
        certificate,
        Duration::from_secs(5),
        b"refused-must-not-relay",
    )
    .await
    .expect("drive refused strict DTLS 1.3 client");
    assert!(
        refused.connected,
        "{case}: the peer must reach the certificate stage (parse the CertificateRequest and \
         send its authentication flight) for the refusal to mean anything ({})",
        refused.state()
    );
    assert!(
        refused.echo.is_none(),
        "{case}: a refused peer must never have application data relayed ({})",
        refused.state()
    );
    assert_eq!(
        delivered.load(std::sync::atomic::Ordering::SeqCst),
        delivered_before,
        "{case}: a refused DTLS 1.3 handshake must never be delivered through accept()"
    );
}

/// A frontend DTLS 1.3 listener that requires client certificates must send a
/// `CertificateRequest` a strict, independent parser accepts (issue #7000).
///
/// The vendored dimpl server used to send `certificate_authorities` with an
/// empty list, which RFC 8446 §4.2.4 forbids; registry dimpl 0.8.0 (like
/// Chrome/BoringSSL) drops that flight, so the accepted control below never
/// connected. The vendored client tolerates the empty list, so the
/// vendored-client tests above cannot catch this. The fix only omits the
/// extension, so admission must still fail closed: a certificate from a CA the
/// verifier does not trust, and an empty client `Certificate` (which dimpl
/// completes the handshake on, leaving Ferrum's verified-certificate gate to
/// refuse it), must never be delivered through `accept()` or relayed.
#[tokio::test]
async fn test_frontend_dtls13_client_auth_interoperates_with_strict_certificate_request_parser() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let accepted_ca = generate_ca("DTLS 1.3 accepted client CA");
    let foreign_ca = generate_ca("DTLS 1.3 foreign client CA");
    let accepted_client = generate_client_auth_cert(&accepted_ca, "accepted-client", &["client-a"]);
    let foreign_client = generate_client_auth_cert(&foreign_ca, "foreign-client", &["client-b"]);

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(accepted_ca.cert_der.clone()))
        .expect("add accepted client CA");
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .expect("build DTLS client verifier");

    // The posture `dtls::build_frontend_dtls_config` produces for a listener
    // with a client CA; the server endpoint is Ferrum's auto-sensing one, which
    // negotiates DTLS 1.3 with this client.
    let frontend_config = ferrum_edge::dtls::FrontendDtlsConfig {
        dimpl_config: Arc::new(
            dimpl::Config::builder()
                .require_client_certificate(true)
                .build()
                .expect("build frontend DTLS config"),
        ),
        certificate: dimpl::certificate::generate_self_signed_certificate()
            .expect("generate server cert")
            .into(),
        client_cert_verifier: Some(verifier),
        client_trust: None,
    };

    let server = Arc::new(
        bind_dtls(
            "127.0.0.1:0".parse().expect("server bind address"),
            frontend_config,
        )
        .await
        .expect("bind mTLS DTLS server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let acceptor_delivered = delivered.clone();
    let server_acceptor = server.clone();
    let accept_task = tokio::spawn(async move {
        while let Ok((conn, _addr)) = server_acceptor.accept().await {
            acceptor_delivered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                loop {
                    match conn.recv().await {
                        Ok(data) if !data.is_empty() => {
                            if conn.send(&data).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    let accepted_socket = UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind accepted client socket");
    accepted_socket
        .connect(server_addr)
        .await
        .expect("connect accepted client");
    let admitted = strict_dtls13_client_handshake_on(
        accepted_socket,
        strict_dtls13_certificate(&accepted_client),
        Duration::from_secs(10),
        b"strict-dtls13-mtls",
    )
    .await
    .expect("drive accepted strict DTLS 1.3 client");
    assert!(
        admitted.connected,
        "a strict DTLS 1.3 client must accept the server's CertificateRequest and complete \
         the handshake ({})",
        admitted.state()
    );
    assert!(
        admitted.transport_error.is_none(),
        "an admitted strict DTLS 1.3 session must not end on a record the client rejects ({})",
        admitted.state()
    );
    assert!(
        admitted.echo.as_deref() == Some(&b"strict-dtls13-mtls"[..]),
        "an admitted strict DTLS 1.3 mTLS session must relay application data ({})",
        admitted.state()
    );
    assert_eq!(
        delivered.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly the admitted session reaches the proxy"
    );

    assert_strict_dtls13_peer_refused(
        server_addr,
        strict_dtls13_certificate(&foreign_client),
        "certificate from a CA the verifier does not trust",
        &delivered,
        1,
    )
    .await;

    // An empty client Certificate with a usable signing key, the shape dimpl
    // 0.8.0's own `dtls13_empty_client_certificate_is_rejected_when_required`
    // drives.
    assert_strict_dtls13_peer_refused(
        server_addr,
        strict_dimpl::DtlsCertificate {
            certificate: Vec::new(),
            private_key: strict_dtls13_certificate(&foreign_client).private_key,
        },
        "empty client Certificate",
        &delivered,
        1,
    )
    .await;

    server.close().await;
    accept_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(5), run_task).await;
}

/// The offer fields of one DTLS ClientHello record (issue #7646).
struct ObservedClientHello {
    random: Vec<u8>,
    cookie: Vec<u8>,
    cipher_suites: Vec<u16>,
    extensions: Vec<u16>,
}

const EXT_USE_SRTP: u16 = 0x000E;

/// Parse an unfragmented DTLS ClientHello record into its offer fields.
fn parse_client_hello_record(packet: &[u8]) -> ObservedClientHello {
    assert!(packet.len() > 25, "record too short for a ClientHello");
    assert_eq!(packet[0], 22, "handshake record");
    assert_eq!(packet[13], 1, "ClientHello message");
    let body = &packet[25..];
    let be16 = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    let session_id_end = 35 + body[34] as usize;
    let cookie_end = session_id_end + 1 + body[session_id_end] as usize;
    let suites_end = cookie_end + 2 + be16(cookie_end);
    let compression = suites_end;
    let extensions_start = compression + 1 + body[compression] as usize + 2;
    let mut extensions = Vec::new();
    let mut at = extensions_start;
    while at + 4 <= body.len() {
        extensions.push(be16(at) as u16);
        at += 4 + be16(at + 2);
    }
    ObservedClientHello {
        random: body[2..34].to_vec(),
        cookie: body[session_id_end + 1..cookie_end].to_vec(),
        cipher_suites: body[cookie_end + 2..suites_end]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect(),
        extensions,
    }
}

/// A DTLS 1.2 HelloVerifyRequest record carrying `cookie`.
fn hello_verify_request_record(cookie: &[u8]) -> Vec<u8> {
    let mut body = vec![0xFE, 0xFF, cookie.len() as u8];
    body.extend_from_slice(cookie);
    let mut packet = vec![22, 0xFE, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&((body.len() + 12) as u16).to_be_bytes());
    packet.push(3); // hello_verify_request
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    packet.extend_from_slice(&[0; 5]); // message_seq and fragment_offset
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    packet.extend_from_slice(&body);
    packet
}

/// Issue #7646: the backend DTLS client must not offer `use_srtp` (pion/dtls
/// aborts on it, wolfSSL drops the hello), and its ClientHello after a
/// HelloVerifyRequest must re-offer the first hello's cipher suites
/// (RFC 6347 §4.2.1; pion/dtls v3.1.13+ rejects a changed retry).
#[tokio::test]
async fn test_backend_dtls_client_hello_omits_use_srtp_and_keeps_offer_after_hello_verify_request()
{
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let server_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
    let server_addr = server_socket.local_addr().unwrap();
    let client_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
    client_socket.connect(server_addr).await.unwrap();

    let proxy = build_dtls_proxy("localhost", server_addr.port(), None);
    let mut params = ferrum_edge::dtls::build_backend_dtls_config(
        &proxy,
        &proxy.backend_host,
        true,
        &std::sync::Arc::new(Vec::new()),
        None,
        None,
    )
    .expect("build backend DTLS config");
    assert!(!params.config.offer_srtp());
    params.connect_timeout_ms = 10_000;
    let connect = tokio::spawn(ferrum_edge::dtls::DtlsConnection::connect(
        client_socket,
        params,
    ));

    let mut buf = vec![0u8; 4096];
    let (len, client_addr) =
        tokio::time::timeout(Duration::from_secs(5), server_socket.recv_from(&mut buf))
            .await
            .expect("first ClientHello within 5s")
            .unwrap();
    let first = parse_client_hello_record(&buf[..len]);
    assert!(first.cookie.is_empty());
    assert!(
        first.cipher_suites.iter().any(|suite| *suite >> 8 == 0x13),
        "the auto-sense hello offers DTLS 1.3 suites: {:04x?}",
        first.cipher_suites
    );
    assert!(
        !first.extensions.contains(&EXT_USE_SRTP),
        "first ClientHello must not offer use_srtp: {:04x?}",
        first.extensions
    );

    let cookie = [0xC0u8; 20];
    server_socket
        .send_to(&hello_verify_request_record(&cookie), client_addr)
        .await
        .unwrap();

    // Skip any retransmission of the cookieless hello.
    let retry = loop {
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(5), server_socket.recv_from(&mut buf))
                .await
                .expect("cookie ClientHello within 5s")
                .unwrap();
        let hello = parse_client_hello_record(&buf[..len]);
        if !hello.cookie.is_empty() {
            break hello;
        }
    };
    connect.abort();

    assert_eq!(retry.cookie, cookie);
    assert_eq!(retry.random, first.random, "RFC 6347 §4.2.1: same random");
    assert_eq!(
        retry.cipher_suites, first.cipher_suites,
        "RFC 6347 §4.2.1: same cipher_suites"
    );
    assert!(
        !retry.extensions.contains(&EXT_USE_SRTP),
        "cookie ClientHello must not offer use_srtp: {:04x?}",
        retry.extensions
    );
}

/// The driver of a backend connection takes over the timer of the client's last
/// flight. It repeats that flight although the backend stays silent and no
/// application data moves.
#[tokio::test]
async fn test_backend_dtls13_client_repeats_its_unacknowledged_last_flight() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let server_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
    let client_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
    client_socket
        .connect(server_socket.local_addr().unwrap())
        .await
        .unwrap();
    let certificate =
        || dimpl::certificate::generate_self_signed_certificate().expect("generate certificate");
    let params = ferrum_edge::dtls::BackendDtlsParams {
        config: Arc::new(dimpl::Config::builder().build().expect("client config")),
        certificate: certificate().into(),
        server_name: None,
        server_cert_verifier: None,
        connect_timeout_ms: 10_000,
    };
    let connect = tokio::spawn(ferrum_edge::dtls::DtlsConnection::connect(
        client_socket,
        params,
    ));

    let config = dimpl::Config::builder().use_server_cookie(false).build();
    let config = Arc::new(config.expect("server config"));
    let mut server = dimpl::Dtls::new_13(config, certificate(), Instant::now());
    server.handle_timeout(Instant::now()).expect("start server");
    let mut buf = vec![0u8; 4096];
    let mut out_buf = vec![0u8; 4096];

    // Complete the handshake, but keep the acknowledgement that ends it.
    let mut completed = false;
    while !completed {
        let (len, client_addr) =
            tokio::time::timeout(Duration::from_secs(5), server_socket.recv_from(&mut buf))
                .await
                .expect("handshake datagram within 5s")
                .unwrap();
        server.handle_packet(&buf[..len]).expect("client flight");
        loop {
            match server.poll_output(&mut out_buf) {
                dimpl::Output::Connected => completed = true,
                dimpl::Output::Packet(data) if !completed => {
                    server_socket.send_to(data, client_addr).await.unwrap();
                }
                dimpl::Output::Timeout(_) => break,
                _ => {}
            }
        }
    }
    let connection = tokio::time::timeout(Duration::from_secs(5), connect)
        .await
        .expect("client connects within 5s")
        .expect("connect task")
        .expect("client handshake");

    let (len, _) = tokio::time::timeout(Duration::from_secs(5), server_socket.recv_from(&mut buf))
        .await
        .expect("the last flight is repeated within 5s")
        .unwrap();
    server.handle_packet(&buf[..len]).expect("repeated flight");
    assert!(
        matches!(server.poll_output(&mut out_buf), dimpl::Output::Packet(_)),
        "the server acknowledges the repeated flight"
    );
    connection.close().await;
}

/// A backend connection does not fail because of a datagram that does not tell which
/// DTLS version the backend speaks. The ClientHello is still repeated while such
/// datagrams keep coming, and the backend's answer may arrive out of order.
#[tokio::test]
async fn test_backend_dtls_client_waits_for_the_answer_that_tells_the_version() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let certificate =
        || dimpl::certificate::generate_self_signed_certificate().expect("generate certificate");
    let strays: [Vec<u8>; 4] = [
        // No DTLS record
        vec![0xFF; 64],
        // A protected DTLS 1.3 record
        [&[0x2E_u8, 0, 0, 0, 40][..], &[0x5A; 40]].concat(),
        // A protected DTLS 1.2 record
        [
            &[23_u8, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, 1, 0, 40][..],
            &[0x5A; 40],
        ]
        .concat(),
        // The second fragment of a Certificate message
        [
            &[22_u8, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, 0, 52][..],
            &[11, 0, 0, 80, 0, 1, 0, 0, 40, 0, 0, 40],
            &[0; 40],
        ]
        .concat(),
    ];

    for is_dtls13 in [false, true] {
        let server_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
        let client_socket = UdpSocket::bind_test("127.0.0.1:0").await.unwrap();
        client_socket
            .connect(server_socket.local_addr().unwrap())
            .await
            .unwrap();
        let params = ferrum_edge::dtls::BackendDtlsParams {
            config: Arc::new(dimpl::Config::builder().build().expect("client config")),
            certificate: certificate().into(),
            server_name: None,
            server_cert_verifier: None,
            connect_timeout_ms: 20_000,
        };
        let connect = tokio::spawn(ferrum_edge::dtls::DtlsConnection::connect(
            client_socket,
            params,
        ));

        // The backend misses the first ClientHello.
        let mut buf = vec![0u8; 4096];
        let (_, client_addr) =
            tokio::time::timeout(Duration::from_secs(5), server_socket.recv_from(&mut buf))
                .await
                .expect("ClientHello within 5s")
                .unwrap();
        let repeated = async {
            let mut interval = tokio::time::interval(Duration::from_millis(1));
            loop {
                tokio::select! {
                    received = server_socket.recv_from(&mut buf) => return received.unwrap().0,
                    _ = interval.tick() => {
                        for stray in &strays {
                            server_socket.send_to(stray, client_addr).await.unwrap();
                        }
                    }
                }
            }
        };
        let len = tokio::time::timeout(Duration::from_secs(10), repeated)
            .await
            .expect("the ClientHello is repeated within 10s");

        // The answer takes several datagrams, and the first one arrives last.
        let config = dimpl::Config::builder().use_server_cookie(false).mtu(400);
        let config = Arc::new(config.build().expect("server config"));
        let mut server = if is_dtls13 {
            dimpl::Dtls::new_13(config, certificate(), Instant::now())
        } else {
            dimpl::Dtls::new_12(config, certificate(), Instant::now())
        };
        server.handle_timeout(Instant::now()).expect("start server");
        server.handle_packet(&buf[..len]).expect("ClientHello");

        let handshake = async {
            let mut out_buf = vec![0u8; 4096];
            let mut is_first_flight = true;
            let mut connected = false;
            loop {
                let mut flight = Vec::new();
                let deadline = loop {
                    match server.poll_output(&mut out_buf) {
                        dimpl::Output::Packet(data) => flight.push(data.to_vec()),
                        dimpl::Output::Connected => connected = true,
                        dimpl::Output::Timeout(deadline) => break deadline,
                        _ => {}
                    }
                };
                if is_first_flight && !flight.is_empty() {
                    assert!(flight.len() > 1, "the answer is split");
                    flight.rotate_left(1);
                    is_first_flight = false;
                }
                for datagram in &flight {
                    server_socket.send_to(datagram, client_addr).await.unwrap();
                }
                if connected {
                    return;
                }
                tokio::select! {
                    received = server_socket.recv_from(&mut buf) => {
                        let (len, _) = received.unwrap();
                        server.handle_packet(&buf[..len]).expect("client flight");
                    }
                    _ = tokio::time::sleep_until(deadline.into()) => {
                        server.handle_timeout(Instant::now()).expect("server timers");
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), handshake)
            .await
            .expect("the backend completes the handshake within 10s");
        let connection = tokio::time::timeout(Duration::from_secs(5), connect)
            .await
            .expect("the client connects within 5s")
            .expect("connect task")
            .expect("client handshake");
        connection.close().await;
    }
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every client whose certificate the listener refuses is turned away, but they share
/// one warning per second instead of writing one each.
#[tokio::test]
async fn test_frontend_dtls_refused_client_certificates_share_a_warning() {
    const CLIENTS: usize = 12;

    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    // The test runtime has one thread, so this covers the session drivers too.
    let _guard = tracing::subscriber::set_default(subscriber);

    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let accepted_ca = generate_ca("DTLS accepted client CA");
    let other_ca = generate_ca("DTLS other client CA");
    let client = generate_client_auth_cert(&other_ca, "other-client", &["client-b"]);
    let client_chain = ferrum_edge::dtls::load_dtls_certificate(
        &write_pem(&temp_dir, "client.pem", &client.cert_pem),
        &write_pem(&temp_dir, "client.key", &client.key_pem),
    )
    .expect("load client identity");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(accepted_ca.cert_der.clone()))
        .expect("add accepted client CA");
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .expect("build DTLS client verifier");

    let server = Arc::new(
        bind_dtls(
            "127.0.0.1:0".parse().expect("server bind address"),
            ferrum_edge::dtls::FrontendDtlsConfig {
                dimpl_config: Arc::new(
                    dimpl::Config::builder()
                        .require_client_certificate(true)
                        .build()
                        .expect("build frontend DTLS config"),
                ),
                certificate: dimpl::certificate::generate_self_signed_certificate()
                    .expect("generate server cert")
                    .into(),
                client_cert_verifier: Some(verifier),
                client_trust: None,
            },
        )
        .await
        .expect("bind mTLS DTLS server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    // All at once, so that they are refused within about the same second.
    let outcomes = futures::future::join_all((0..CLIENTS).map(|_| {
        dtls12_client_handshake(
            server_addr,
            client_chain.clone(),
            Duration::from_secs(5),
            None,
        )
    }))
    .await;
    for outcome in outcomes {
        let outcome = outcome.expect("drive refused DTLS 1.2 client");
        assert!(!outcome.connected, "the certificate must be refused");
        assert!(
            outcome.server_datagrams > 0,
            "the listener must have answered: {:?}",
            outcome.transport_error
        );
    }

    let captured = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let warnings = captured
        .lines()
        .filter(|line| line.contains("Client cert validation failed"))
        .count();
    assert!(
        (1..CLIENTS).contains(&warnings),
        "{CLIENTS} refusals wrote {warnings} warnings:\n{captured}"
    );

    server.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run_task).await;
}

/// A datagram over the plaintext limit is refused on its own, and the sessions of a
/// listener share one warning per second about them.
#[tokio::test]
async fn test_frontend_dtls_oversized_datagrams_share_a_warning() {
    const SESSIONS: usize = 12;
    const DATAGRAMS_PER_SESSION: usize = 5;

    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    // The test runtime has one thread, so this covers the session drivers too.
    let _guard = tracing::subscriber::set_default(subscriber);

    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let server = Arc::new(
        bind_dtls(
            "127.0.0.1:0".parse().expect("server bind address"),
            ferrum_edge::dtls::FrontendDtlsConfig {
                dimpl_config: Arc::new(
                    dimpl::Config::builder()
                        .require_client_certificate(false)
                        .build()
                        .expect("build frontend DTLS config"),
                ),
                certificate: dimpl::certificate::generate_self_signed_certificate()
                    .expect("generate server cert")
                    .into(),
                client_cert_verifier: None,
                client_trust: None,
            },
        )
        .await
        .expect("bind DTLS server"),
    );
    let server_addr = server.local_addr();
    let server_runner = server.clone();
    let run_task = tokio::spawn(async move { server_runner.run().await });

    let maximum = ferrum_edge::dtls::max_plaintext_bytes();
    let oversized = vec![0u8; maximum + 1];
    let mut client_addrs = Vec::new();
    let since = Instant::now();
    for _ in 0..SESSIONS {
        let client = crate::scaffolding::clients::dtls::DtlsClient::connect(server_addr)
            .await
            .expect("DTLS handshake");
        let (session, client_addr) = tokio::time::timeout(Duration::from_secs(10), server.accept())
            .await
            .expect("accept timeout")
            .expect("accept DTLS session");
        client_addrs.push(client_addr);
        for _ in 0..DATAGRAMS_PER_SESSION {
            let error = session
                .send(&oversized)
                .await
                .expect_err("a datagram over the limit must be refused");
            assert!(error.to_string().contains("max_plaintext"), "{error}");
        }

        session
            .send(b"within the limit")
            .await
            .expect("the session must stay usable");
        let received = client
            .recv_datagram_with_timeout(Duration::from_secs(10))
            .await
            .expect("receive the datagram within the limit");
        assert_eq!(received, b"within the limit");
        client.close().await;
    }

    // One more in a later window, which must report everything withheld until then.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let client = crate::scaffolding::clients::dtls::DtlsClient::connect(server_addr)
        .await
        .expect("DTLS handshake");
    let (session, _) = tokio::time::timeout(Duration::from_secs(10), server.accept())
        .await
        .expect("accept timeout")
        .expect("accept DTLS session");
    session
        .send(&oversized)
        .await
        .expect_err("a datagram over the limit must be refused");
    client.close().await;

    let captured = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let warnings: Vec<&str> = captured
        .lines()
        .filter(|line| line.contains("DTLS dropping oversized datagram"))
        .collect();
    let first = warnings
        .first()
        .expect("the first oversized datagram must be reported");
    for field in [
        format!("({} bytes, max {maximum})", maximum + 1),
        format!("client={}", client_addrs[0]),
        "drops=1 suppressed=0".to_string(),
    ] {
        assert!(first.contains(&field), "{field}: {first}");
    }
    let number = |line: &str, field: &str| -> usize {
        line.split_once(field)
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("{field} is missing: {line}"))
    };
    let mut covered = 0;
    for line in &warnings {
        covered += number(line, "suppressed=") + 1;
        assert_eq!(number(line, "drops="), covered, "{captured}");
    }
    assert_eq!(
        covered,
        SESSIONS * DATAGRAMS_PER_SESSION + 1,
        "the record of a later window covers every drop:\n{captured}"
    );
    // One for each second that began, and one for the partial second before it.
    let limit = since.elapsed().as_secs() as usize + 2;
    assert!(
        warnings.len() <= limit,
        "expected at most {limit} warnings, got {}:\n{captured}",
        warnings.len()
    );

    server.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), run_task).await;
}
