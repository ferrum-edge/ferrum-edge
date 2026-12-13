//! Translation, status, conflict-arbitration, and live multi-certificate
//! data-path integration tests for Gateway API `TLSRoute` Terminate mode
//! (`TLSRouteModeTerminate`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use ferrum_edge::adaptive_buffer::AdaptiveBufferTracker;
use ferrum_edge::circuit_breaker::CircuitBreakerCache;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, GatewayConfig, Proxy};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
    translate_k8s_objects_collecting_skips,
};
use ferrum_edge::consumer_index::ConsumerIndex;
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::{
    FERRUM_GATEWAY_CONTROLLER_NAME, plan_gateway_api_status_updates,
};
use ferrum_edge::load_balancer::LoadBalancerCache;
use ferrum_edge::overload::OverloadState;
use ferrum_edge::plugin_cache::PluginCache;
use ferrum_edge::proxy::client_ip::TrustedProxies;
use ferrum_edge::proxy::stream_listener::StreamListenerManager;
use ferrum_edge::request_epoch::RequestEpochStore;
use ferrum_edge::tls::TlsPolicy;
use ferrum_edge::tls::multi_cert::{GatewayCertificateInput, load_gateway_multi_cert_tls_config};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::reserve_future_tcp_port;

static INIT_CRYPTO: Once = Once::new();

fn ensure_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn k8s_obj(api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            namespace: namespace.to_string(),
            uid: format!("{namespace}-{kind}-{name}-uid"),
            generation: Some(1),
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn gateway_class() -> K8sObject {
    k8s_obj(
        "gateway.networking.k8s.io/v1",
        "GatewayClass",
        "",
        "ferrum",
        json!({ "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME }),
    )
}

struct GeneratedCert {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
}

fn generate_cert(cn: &str, sans: &[&str]) -> GeneratedCert {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
    let mut params =
        rcgen::CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
            .expect("cert params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
        der: cert.der().to_vec(),
    }
}

fn tls_secret(namespace: &str, name: &str, cert: &GeneratedCert) -> K8sObject {
    let b64 = base64::engine::general_purpose::STANDARD;
    k8s_obj(
        "v1",
        "Secret",
        namespace,
        name,
        json!({
            "type": "kubernetes.io/tls",
            "data": {
                "tls.crt": b64.encode(cert.cert_pem.as_bytes()),
                "tls.key": b64.encode(cert.key_pem.as_bytes()),
            }
        }),
    )
}

fn options_for_namespace(namespace: &str) -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        namespace.to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
    .with_source_namespaces(Vec::new())
}

fn options() -> K8sTranslationOptions {
    options_for_namespace("default")
}

fn find_condition<'a>(conditions: &'a [Value], cond_type: &str) -> &'a Value {
    conditions
        .iter()
        .find(|c| c.get("type").and_then(Value::as_str) == Some(cond_type))
        .unwrap_or_else(|| panic!("missing condition {cond_type} in {conditions:?}"))
}

#[test]
fn tlsroute_terminate_mode_translates_with_default_and_explicit_mode_and_reports_status() {
    ensure_crypto_provider();
    let alpha_cert = generate_cert("alpha", &["alpha.example.com"]);
    let beta_cert = generate_cert("beta", &["beta.example.com"]);
    let secret_a = tls_secret("default", "alpha-tls", &alpha_cert);
    let secret_b = tls_secret("default", "beta-tls", &beta_cert);

    let gateway = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "default",
        "tls-gw",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "term-explicit",
                    "port": 16443,
                    "protocol": "TLS",
                    "hostname": "alpha.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "alpha-tls"}]
                    },
                    "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                },
                {
                    // Omitting `tls.mode` defaults to `Terminate` per Gateway API spec.
                    "name": "term-default",
                    "port": 16444,
                    "protocol": "TLS",
                    "tls": {
                        "certificateRefs": [{"name": "beta-tls"}]
                    },
                    "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                },
                {
                    "name": "passthrough",
                    "port": 16445,
                    "protocol": "TLS",
                    "hostname": "pt.example.com",
                    "tls": {"mode": "Passthrough"},
                    "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                }
            ]
        }),
    );

    let route_alpha = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "alpha-route",
        json!({
            "parentRefs": [{"name": "tls-gw", "sectionName": "term-explicit"}],
            "hostnames": ["alpha.example.com"],
            "rules": [{"backendRefs": [{"name": "alpha-svc", "port": 5432}]}]
        }),
    );
    // Catch-all TLSRoute (no hostnames) attached to unconstrained Terminate listener.
    let route_catchall = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "catchall-route",
        json!({
            "parentRefs": [{"name": "tls-gw", "sectionName": "term-default"}],
            "rules": [{"backendRefs": [{"name": "beta-svc", "port": 6379}]}]
        }),
    );
    // Single TLSRoute attached to BOTH a Terminate listener and a Passthrough listener on different ports.
    let route_pt = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "pt-route",
        json!({
            "parentRefs": [{"name": "tls-gw", "sectionName": "passthrough"}],
            "hostnames": ["pt.example.com"],
            "rules": [{"backendRefs": [{"name": "pt-svc", "port": 8443}]}]
        }),
    );

    let objects = vec![
        gateway_class(),
        secret_a,
        secret_b,
        gateway,
        route_alpha,
        route_catchall,
        route_pt,
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation succeeds");
    assert!(
        translation.config.validate_stream_proxies().is_ok(),
        "translated stream proxies must pass validation: {:?}",
        translation.config.validate_stream_proxies()
    );
    assert_eq!(translation.config.proxies.len(), 3);

    let alpha_proxy = translation
        .config
        .proxies
        .iter()
        .find(|p| p.listen_port == Some(16443))
        .expect("explicit Terminate proxy present");
    assert!(alpha_proxy.frontend_tls);
    assert!(!alpha_proxy.passthrough);
    assert_eq!(alpha_proxy.effective_scheme(), BackendScheme::Tcp);
    assert_eq!(alpha_proxy.hosts, vec!["alpha.example.com".to_string()]);

    let catchall_proxy = translation
        .config
        .proxies
        .iter()
        .find(|p| p.listen_port == Some(16444))
        .expect("default Terminate proxy present");
    assert!(catchall_proxy.frontend_tls);
    assert!(!catchall_proxy.passthrough);
    assert!(
        catchall_proxy.hosts.is_empty(),
        "unconstrained TLSRoute + unconstrained listener must normalize to empty catch-all hosts"
    );

    let pt_proxy = translation
        .config
        .proxies
        .iter()
        .find(|p| p.listen_port == Some(16445))
        .expect("Passthrough proxy present");
    assert!(!pt_proxy.frontend_tls);
    assert!(pt_proxy.passthrough);
    assert_eq!(pt_proxy.hosts, vec!["pt.example.com".to_string()]);

    // Both Terminate listeners' secrets must be materialized into frontend TLS sources.
    assert_eq!(translation.config.frontend_tls_certificate_sources.len(), 2);

    // Gateway listener statuses must report Accepted=True, ResolvedRefs=True, Programmed=True.
    let updates =
        plan_gateway_api_status_updates(&objects, options(), &translation.route_conflicts);
    let gw_update = updates
        .iter()
        .find(|u| u.kind == "Gateway" && u.name == "tls-gw")
        .expect("Gateway status update present");
    let listeners = gw_update.status["listeners"]
        .as_array()
        .expect("listener status array");
    for name in ["term-explicit", "term-default", "passthrough"] {
        let listener_status = listeners
            .iter()
            .find(|l| l.get("name").and_then(Value::as_str) == Some(name))
            .unwrap_or_else(|| panic!("missing listener status for {name}"));
        let conds = listener_status["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conds, "Accepted")["status"].as_str(),
            Some("True"),
            "{name} Accepted: {conds:?}"
        );
        assert_eq!(
            find_condition(conds, "ResolvedRefs")["status"].as_str(),
            Some("True"),
            "{name} ResolvedRefs: {conds:?}"
        );
        assert_eq!(
            find_condition(conds, "Programmed")["status"].as_str(),
            Some("True"),
            "{name} Programmed: {conds:?}"
        );
        assert_eq!(
            listener_status["attachedRoutes"].as_u64(),
            Some(1),
            "{name} attachedRoutes"
        );
    }
}

#[test]
fn tlsroute_terminate_missing_certificate_and_invalid_mode_fail_closed_in_status() {
    ensure_crypto_provider();
    let gateway = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "default",
        "bad-tls-gw",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "missing-cert",
                    "port": 16501,
                    "protocol": "TLS",
                    "tls": {"mode": "Terminate"},
                    "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                },
                {
                    "name": "invalid-mode",
                    "port": 16502,
                    "protocol": "TLS",
                    "tls": {"mode": "Bogus"},
                    "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                }
            ]
        }),
    );

    let objects = vec![gateway_class(), gateway];
    let translation = translate_k8s_objects(&objects, options()).expect("gateway translates");
    assert!(translation.config.proxies.is_empty());

    let updates =
        plan_gateway_api_status_updates(&objects, options(), &translation.route_conflicts);
    let gw_update = updates
        .iter()
        .find(|u| u.kind == "Gateway" && u.name == "bad-tls-gw")
        .expect("Gateway status update");
    let listeners = gw_update.status["listeners"].as_array().unwrap();

    let missing = listeners
        .iter()
        .find(|l| l["name"].as_str() == Some("missing-cert"))
        .unwrap();
    let missing_conds = missing["conditions"].as_array().unwrap();
    assert_eq!(
        find_condition(missing_conds, "Accepted")["status"].as_str(),
        Some("True")
    );
    assert_eq!(
        find_condition(missing_conds, "ResolvedRefs")["status"].as_str(),
        Some("False")
    );
    assert_eq!(
        find_condition(missing_conds, "Programmed")["status"].as_str(),
        Some("False")
    );

    let invalid = listeners
        .iter()
        .find(|l| l["name"].as_str() == Some("invalid-mode"))
        .unwrap();
    let invalid_conds = invalid["conditions"].as_array().unwrap();
    assert_eq!(
        find_condition(invalid_conds, "Accepted")["status"].as_str(),
        Some("False")
    );
    assert_eq!(
        find_condition(invalid_conds, "Accepted")["reason"].as_str(),
        Some("UnsupportedProtocol")
    );
    assert_eq!(
        find_condition(invalid_conds, "Programmed")["status"].as_str(),
        Some("False")
    );
}

#[test]
fn tlsroute_terminate_same_port_conflicts_with_passthrough_and_tcp() {
    ensure_crypto_provider();
    let cert = generate_cert("conflict", &["term.example.com"]);
    let secret = tls_secret("default", "term-cert", &cert);

    // Gateway mixes TLS Terminate and TLS Passthrough on the same port 16600.
    let gw_mixed = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "default",
        "mixed-tls-gw",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "term",
                    "port": 16600,
                    "protocol": "TLS",
                    "hostname": "term.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "term-cert"}]
                    }
                },
                {
                    "name": "pt",
                    "port": 16600,
                    "protocol": "TLS",
                    "hostname": "pt.example.com",
                    "tls": {"mode": "Passthrough"}
                }
            ]
        }),
    );

    let objects = vec![gateway_class(), secret.clone(), gw_mixed];
    let translation = translate_k8s_objects(&objects, options()).expect("translation succeeds");
    assert!(
        translation.config.proxies.is_empty(),
        "conflicted Terminate+Passthrough port must materialize zero proxies"
    );
    let updates =
        plan_gateway_api_status_updates(&objects, options(), &translation.route_conflicts);
    let gw_update = updates
        .iter()
        .find(|u| u.kind == "Gateway" && u.name == "mixed-tls-gw")
        .expect("Gateway status update");
    for name in ["term", "pt"] {
        let listener = gw_update.status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"].as_str() == Some(name))
            .unwrap();
        let conds = listener["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conds, "Conflicted")["status"].as_str(),
            Some("True"),
            "{name} must be Conflicted: {conds:?}"
        );
        assert_eq!(
            find_condition(conds, "Conflicted")["reason"].as_str(),
            Some("ProtocolConflict"),
            "{name} must report ProtocolConflict: {conds:?}"
        );
        assert_eq!(
            find_condition(conds, "Programmed")["status"].as_str(),
            Some("False"),
            "{name} must not be Programmed: {conds:?}"
        );
    }

    // Gateway mixes TLS Terminate and raw TCP on port 16601.
    let gw_tcp_mixed = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "default",
        "mixed-tcp-tls-gw",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "term",
                    "port": 16601,
                    "protocol": "TLS",
                    "hostname": "term.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "term-cert"}]
                    }
                },
                {
                    "name": "raw-tcp",
                    "port": 16601,
                    "protocol": "TCP"
                }
            ]
        }),
    );
    let objects_tcp = vec![gateway_class(), secret, gw_tcp_mixed];
    let translation_tcp =
        translate_k8s_objects(&objects_tcp, options()).expect("translation succeeds");
    let updates_tcp =
        plan_gateway_api_status_updates(&objects_tcp, options(), &translation_tcp.route_conflicts);
    let gw_tcp_update = updates_tcp
        .iter()
        .find(|u| u.kind == "Gateway" && u.name == "mixed-tcp-tls-gw")
        .expect("Gateway status update");
    for name in ["term", "raw-tcp"] {
        let listener = gw_tcp_update.status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"].as_str() == Some(name))
            .unwrap();
        let conds = listener["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conds, "Conflicted")["status"].as_str(),
            Some("True"),
            "{name} must be Conflicted: {conds:?}"
        );
        assert_eq!(
            find_condition(conds, "Conflicted")["reason"].as_str(),
            Some("ProtocolConflict"),
            "{name} must report ProtocolConflict: {conds:?}"
        );
    }
}

async fn spawn_tagged_tcp_echo(
    tag: &'static str,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = socket.read(&mut buf).await
                    && n > 0
                {
                    let mut reply = Vec::with_capacity(tag.len() + 1 + n);
                    reply.extend_from_slice(tag.as_bytes());
                    reply.push(b':');
                    reply.extend_from_slice(&buf[..n]);
                    let _ = socket.write_all(&reply).await;
                    let _ = socket.shutdown().await;
                }
            });
        }
    });
    (port, accepts, handle)
}

async fn tls_roundtrip(
    listen_port: u16,
    server_name: Option<&str>,
    alpn: Vec<Vec<u8>>,
    payload: &[u8],
) -> Result<(Vec<u8>, Option<Vec<u8>>, Vec<u8>), std::io::Error> {
    let mut client_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ferrum_edge::tls::NoVerifier))
        .with_no_client_auth();
    client_cfg.alpn_protocols = alpn;
    if server_name.is_none() {
        client_cfg.enable_sni = false;
    }
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(("127.0.0.1", listen_port)).await?;
    let name = ServerName::try_from(server_name.unwrap_or("localhost").to_string())
        .expect("valid server name");
    let mut tls = connector.connect(name, tcp).await?;
    let (_, server_conn) = tls.get_ref();
    let leaf = server_conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    let negotiated_alpn = server_conn.alpn_protocol().map(|p| p.to_vec());
    tls.write_all(payload).await?;
    tls.shutdown().await?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await?;
    Ok((leaf, negotiated_alpn, resp))
}

#[tokio::test]
async fn tlsroute_terminate_live_multi_cert_sni_routing_and_non_http_alpn() {
    ensure_crypto_provider();
    let (alpha_port, alpha_accepts, _alpha_backend) = spawn_tagged_tcp_echo("ALPHA").await;
    let (beta_port, beta_accepts, _beta_backend) = spawn_tagged_tcp_echo("BETA").await;
    let (catchall_port, catchall_accepts, _catchall_backend) =
        spawn_tagged_tcp_echo("CATCHALL").await;
    let strict_port = reserve_future_tcp_port()
        .expect("reserve strict listener port")
        .drop_and_take_port();
    let catchall_listen_port = reserve_future_tcp_port()
        .expect("reserve catchall listener port")
        .drop_and_take_port();

    let dir = TempDir::new().expect("temp dir");
    let alpha_cert = generate_cert("alpha", &["alpha.example.com"]);
    let beta_cert = generate_cert("beta", &["beta.example.com"]);
    let alpha_cert_path = dir.path().join("alpha.crt");
    let alpha_key_path = dir.path().join("alpha.key");
    let beta_cert_path = dir.path().join("beta.crt");
    let beta_key_path = dir.path().join("beta.key");
    std::fs::write(&alpha_cert_path, &alpha_cert.cert_pem).expect("write alpha cert");
    std::fs::write(&alpha_key_path, &alpha_cert.key_pem).expect("write alpha key");
    std::fs::write(&beta_cert_path, &beta_cert.cert_pem).expect("write beta cert");
    std::fs::write(&beta_key_path, &beta_cert.key_pem).expect("write beta key");

    // Translate real Gateway API resources:
    // - `strict_port` has exact SNI listeners (`alpha`, `beta`) and NO catch-all.
    // - `catchall_listen_port` has `alpha` + an unconstrained catch-all Terminate listener.
    let secret_a = tls_secret("default", "alpha-tls", &alpha_cert);
    let secret_b = tls_secret("default", "beta-tls", &beta_cert);
    let gateway = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "default",
        "live-tls-gw",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "alpha",
                    "port": strict_port,
                    "protocol": "TLS",
                    "hostname": "alpha.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "alpha-tls"}]
                    }
                },
                {
                    "name": "beta",
                    "port": strict_port,
                    "protocol": "TLS",
                    "hostname": "beta.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "beta-tls"}]
                    }
                },
                {
                    "name": "catchall-alpha",
                    "port": catchall_listen_port,
                    "protocol": "TLS",
                    "hostname": "alpha.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "alpha-tls"}]
                    }
                },
                {
                    "name": "catchall-default",
                    "port": catchall_listen_port,
                    "protocol": "TLS",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "alpha-tls"}]
                    }
                }
            ]
        }),
    );
    let route_a = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "route-alpha",
        json!({
            "parentRefs": [
                {"name": "live-tls-gw", "sectionName": "alpha"},
                {"name": "live-tls-gw", "sectionName": "catchall-alpha"}
            ],
            "hostnames": ["alpha.example.com"],
            "rules": [{"backendRefs": [{"name": "alpha-svc", "port": alpha_port}]}]
        }),
    );
    let route_b = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "route-beta",
        json!({
            "parentRefs": [{"name": "live-tls-gw", "sectionName": "beta"}],
            "hostnames": ["beta.example.com"],
            "rules": [{"backendRefs": [{"name": "beta-svc", "port": beta_port}]}]
        }),
    );
    let route_catchall = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "route-catchall",
        json!({
            "parentRefs": [{"name": "live-tls-gw", "sectionName": "catchall-default"}],
            "rules": [{"backendRefs": [{"name": "catchall-svc", "port": catchall_port}]}]
        }),
    );

    let translation = translate_k8s_objects(
        &[
            gateway_class(),
            secret_a,
            secret_b,
            gateway,
            route_a,
            route_b,
            route_catchall,
        ],
        options(),
    )
    .expect("translation succeeds");
    assert!(translation.config.validate_stream_proxies().is_ok());

    let mut cfg: GatewayConfig = translation.config;
    cfg.resolve_dispatch_kind();
    let config_arc = Arc::new(ArcSwap::from_pointee(cfg.clone()));

    let mut dns_overrides = HashMap::new();
    dns_overrides.insert(
        "alpha-svc.default.svc.cluster.local".to_string(),
        "127.0.0.1".to_string(),
    );
    dns_overrides.insert(
        "beta-svc.default.svc.cluster.local".to_string(),
        "127.0.0.1".to_string(),
    );
    dns_overrides.insert(
        "catchall-svc.default.svc.cluster.local".to_string(),
        "127.0.0.1".to_string(),
    );
    let dns_cache = DnsCache::new(DnsConfig {
        global_overrides: dns_overrides,
        ..DnsConfig::default()
    });
    let lb_cache = Arc::new(LoadBalancerCache::new(&cfg));
    let consumer_index = Arc::new(ConsumerIndex::new(&cfg.consumers));
    let plugin_cache = Arc::new(PluginCache::new(&cfg).expect("plugin cache"));
    let request_epoch = Arc::new(RequestEpochStore::from_runtime_parts(
        cfg.clone(),
        &plugin_cache,
        &consumer_index,
        &lb_cache,
    ));
    let cb_cache = Arc::new(CircuitBreakerCache::new());

    // Build the exact multi-cert ServerConfig used in production (which sets HTTP ALPN).
    // StreamListenerManager must derive an ALPN-free companion config for SNI-routed /
    // Gateway API terminating TLS listeners so arbitrary non-HTTP ALPN proposals succeed.
    let tls_policy = TlsPolicy::from_env_config(&EnvConfig::default()).expect("tls policy");
    let multi_cert_tls = load_gateway_multi_cert_tls_config(
        &[
            GatewayCertificateInput {
                cert_source: alpha_cert_path.to_string_lossy().into_owned(),
                key_source: alpha_key_path.to_string_lossy().into_owned(),
                hostname: Some("alpha.example.com".to_string()),
                identity: "default/live-tls-gw/alpha".to_string(),
                is_default: true,
            },
            GatewayCertificateInput {
                cert_source: beta_cert_path.to_string_lossy().into_owned(),
                key_source: beta_key_path.to_string_lossy().into_owned(),
                hostname: Some("beta.example.com".to_string()),
                identity: "default/live-tls-gw/beta".to_string(),
                is_default: false,
            },
        ],
        None,
        None,
        &tls_policy,
        30,
        30,
        &[],
    )
    .expect("multi-cert ServerConfig");
    assert!(
        !multi_cert_tls.alpn_protocols.is_empty(),
        "HTTP ServerConfig carries ALPN protocols that stream listener must strip"
    );

    let manager = StreamListenerManager::new(
        "127.0.0.1".parse::<IpAddr>().unwrap(),
        config_arc,
        dns_cache,
        request_epoch,
        cb_cache,
        Some(multi_cert_tls.clone()),
        false,
        None,
        30,
        30,
        5,
        10_000,
        10,
        None,
        Arc::new(Vec::new()),
        Arc::new(AdaptiveBufferTracker::new(
            true, true, 300, 8192, 262_144, 65_536, 6000,
        )),
        64,
        false,
        2048,
        1,
        256,
        Arc::new(OverloadState::new()),
        false,
        false,
        false,
        0,
        false,
        false,
        Arc::new(TrustedProxies::none()),
    );
    // Deliberately enable stream SNI plaintext fallback to prove terminating TLS
    // listeners (including catch-all terminating listeners) still fail closed on
    // non-TLS clients.
    manager.set_stream_sni_plaintext_fallback(true);

    // Verify snapshot_frontend_tls_config preserves Arc pointer identity.
    let snapped = manager
        .snapshot_frontend_tls_config()
        .expect("frontend TLS snapshot present");
    assert!(Arc::ptr_eq(&snapped, &multi_cert_tls));

    let failures = manager.reconcile().await;
    assert!(
        failures.is_empty(),
        "terminating SNI stream listeners must bind cleanly: {failures:?}"
    );
    manager
        .wait_until_started(Duration::from_secs(5))
        .await
        .expect("listeners started");

    // 1. Alpha with custom non-HTTP ALPN: must succeed, present alpha cert, and reach ALPHA backend.
    let (leaf_a, _, reply_a) = tls_roundtrip(
        strict_port,
        Some("alpha.example.com"),
        vec![b"custom-db/1".to_vec()],
        b"ping-a",
    )
    .await
    .expect("alpha TLS termination must succeed even with custom non-HTTP ALPN");
    assert_eq!(leaf_a, alpha_cert.der);
    assert_eq!(reply_a, b"ALPHA:ping-a");
    assert_eq!(alpha_accepts.load(Ordering::SeqCst), 1);

    // 2. Beta with no ALPN: must succeed, present beta cert, and reach BETA backend.
    let (leaf_b, _, reply_b) =
        tls_roundtrip(strict_port, Some("beta.example.com"), Vec::new(), b"ping-b")
            .await
            .expect("beta TLS termination must succeed");
    assert_eq!(leaf_b, beta_cert.der);
    assert_eq!(reply_b, b"BETA:ping-b");
    assert_eq!(beta_accepts.load(Ordering::SeqCst), 1);

    // 3. Unmatched SNI on strict port must fail closed before backend dial.
    let unknown_result = tls_roundtrip(
        strict_port,
        Some("unknown.example.com"),
        Vec::new(),
        b"ping-u",
    )
    .await;
    assert!(
        unknown_result.is_err(),
        "unmatched SNI must be refused fail closed: {unknown_result:?}"
    );
    assert_eq!(alpha_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(beta_accepts.load(Ordering::SeqCst), 1);

    // 4. Catch-all terminating port handles unknown SNI AND no-SNI TLS clients via catchall backend.
    let (leaf_u, _, reply_u) = tls_roundtrip(
        catchall_listen_port,
        Some("other.example.com"),
        vec![b"postgres".to_vec()],
        b"ping-catchall-sni",
    )
    .await
    .expect("catch-all terminating listener must handle unmatched SNI");
    assert_eq!(leaf_u, alpha_cert.der);
    assert_eq!(reply_u, b"CATCHALL:ping-catchall-sni");

    let (leaf_nosni, _, reply_nosni) =
        tls_roundtrip(catchall_listen_port, None, Vec::new(), b"ping-nosni")
            .await
            .expect("catch-all terminating listener must handle TLS without SNI");
    assert_eq!(leaf_nosni, alpha_cert.der);
    assert_eq!(reply_nosni, b"CATCHALL:ping-nosni");
    assert_eq!(catchall_accepts.load(Ordering::SeqCst), 2);

    // 5. Plaintext clients on BOTH strict and catch-all terminating TLS listeners
    //    must fail closed even when `stream_sni_plaintext_fallback = true`.
    for port in [strict_port, catchall_listen_port] {
        let mut plain = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        plain
            .write_all(b"GET / HTTP/1.1\r\nHost: alpha.example.com\r\n\r\n")
            .await
            .expect("write plaintext");
        let mut plain_resp = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(3), plain.read_to_end(&mut plain_resp))
                .await
                .expect("plaintext connection must close promptly");
        assert!(
            plain_resp.is_empty(),
            "plaintext client on terminating TLS listener (port {port}) must receive no backend bytes (got {:?}, res={:?})",
            plain_resp,
            read_res
        );
    }
    assert_eq!(alpha_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(beta_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(catchall_accepts.load(Ordering::SeqCst), 2);

    manager.shutdown_all().await;
}

#[test]
fn cross_namespace_listenerset_tls_terminate_colocates_proxy_and_certificate_in_gateway_namespace()
{
    let cert = generate_cert("ls-term", &["ls.example.com"]);
    let secret = tls_secret("apps", "ls-cert", &cert);
    let gateway = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "infra",
        "shared-gw",
        json!({
            "gatewayClassName": "ferrum",
            "allowedListeners": {
                "namespaces": { "from": "All" }
            },
            "listeners": [{
                "name": "http",
                "port": 16800,
                "protocol": "HTTP"
            }]
        }),
    );
    // ListenerSet in `apps` attaches to Gateway in `infra`, omitting `tls.mode`
    // (must default to Terminate per Gateway API spec).
    let listenerset = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "ListenerSet",
        "apps",
        "apps-tls-ls",
        json!({
            "parentRef": {
                "name": "shared-gw",
                "namespace": "infra"
            },
            "listeners": [{
                "name": "tls-term",
                "port": 16801,
                "protocol": "TLS",
                "hostname": "ls.example.com",
                "tls": {
                    "certificateRefs": [{"name": "ls-cert"}]
                }
            }]
        }),
    );
    let route = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "apps",
        "apps-tls-route",
        json!({
            "parentRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "ListenerSet",
                "name": "apps-tls-ls",
                "sectionName": "tls-term"
            }],
            "hostnames": ["ls.example.com"],
            "rules": [{"backendRefs": [{"name": "app-svc", "port": 9000}]}]
        }),
    );

    let objects = vec![gateway_class(), secret, gateway, listenerset, route];

    let translation = translate_k8s_objects(&objects, options_for_namespace("infra"))
        .expect("cluster translation succeeds");
    assert_eq!(
        translation.config.proxies.len(),
        1,
        "cluster translation must materialize the cross-namespace ListenerSet TLSRoute proxy"
    );
    let proxy = &translation.config.proxies[0];
    assert!(proxy.frontend_tls && !proxy.passthrough);
    assert_eq!(proxy.listen_port, Some(16801));
    assert_eq!(
        proxy.namespace, "infra",
        "terminating TLSRoute proxy on a cross-namespace ListenerSet must materialize in the parent Gateway namespace"
    );
    assert!(
        translation
            .config
            .frontend_tls_certificate_sources
            .iter()
            .any(|src| {
                src.namespace == "infra" && src.cert_path.starts_with("k8s://apps/ls-cert#tls.crt")
            }),
        "Gateway namespace must carry the ListenerSet TLS certificate alongside the proxy: {:?}",
        translation.config.frontend_tls_certificate_sources
    );

    // Simulate CP per-DP namespace filtering for `infra` vs `apps`:
    // - `infra` DP retains BOTH the terminating proxy AND the ListenerSet certificate.
    // - `apps` DP retains NEITHER (no orphan proxy split away from its cert slot).
    let mut infra_dp_cfg = translation.config.clone();
    infra_dp_cfg.proxies.retain(|p| p.namespace == "infra");
    infra_dp_cfg.filter_frontend_tls_to_namespace("infra");
    assert_eq!(infra_dp_cfg.proxies.len(), 1);
    assert_eq!(infra_dp_cfg.frontend_tls_certificate_sources.len(), 1);
    assert!(
        infra_dp_cfg
            .frontend_tls_cert_path
            .as_deref()
            .is_some_and(|path| path.starts_with("k8s://apps/ls-cert#tls.crt")),
        "infra DP default cert path mismatch: {:?}",
        infra_dp_cfg.frontend_tls_cert_path
    );

    let mut apps_dp_cfg = translation.config.clone();
    apps_dp_cfg.proxies.retain(|p| p.namespace == "apps");
    apps_dp_cfg.filter_frontend_tls_to_namespace("apps");
    assert!(
        apps_dp_cfg.proxies.is_empty(),
        "apps DP must not receive an orphan terminating proxy without its cert: {:?}",
        apps_dp_cfg.proxies
    );
    assert!(
        apps_dp_cfg.frontend_tls_certificate_sources.is_empty(),
        "apps DP must not receive a foreign Gateway cert slot: {:?}",
        apps_dp_cfg.frontend_tls_certificate_sources
    );

    let updates = plan_gateway_api_status_updates(
        &objects,
        options_for_namespace("infra"),
        &translation.route_conflicts,
    );
    let ls_update = updates
        .iter()
        .find(|u| u.kind == "ListenerSet" && u.name == "apps-tls-ls")
        .expect("ListenerSet status");
    let ls_listener = ls_update.status["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"].as_str() == Some("tls-term"))
        .expect("tls-term listener status");
    let ls_conds = ls_listener["conditions"].as_array().unwrap();
    assert_eq!(
        find_condition(ls_conds, "Accepted")["status"].as_str(),
        Some("True")
    );
    assert_eq!(
        find_condition(ls_conds, "Programmed")["status"].as_str(),
        Some("True")
    );
    assert_eq!(
        find_condition(ls_conds, "Conflicted")["status"].as_str(),
        Some("False")
    );
}

#[test]
fn lower_precedence_listenerset_with_diverging_cert_cannot_withdraw_compatible_gateways() {
    let shared_cert = generate_cert("shared", &["a.example.com", "b.example.com"]);
    let other_cert = generate_cert("other", &["c.example.com"]);
    let secret_shared = tls_secret("ns-a", "shared-cert", &shared_cert);
    let secret_other = tls_secret("ns-a", "other-cert", &other_cert);
    let ref_grant = k8s_obj(
        "gateway.networking.k8s.io/v1beta1",
        "ReferenceGrant",
        "ns-a",
        "allow-ns-b-cert",
        json!({
            "from": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "ns-b"
            }],
            "to": [{
                "group": "",
                "kind": "Secret",
                "name": "shared-cert"
            }]
        }),
    );

    let mut gw_a = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "ns-a",
        "gw-a",
        json!({
            "gatewayClassName": "ferrum",
            "allowedListeners": { "namespaces": { "from": "Same" } },
            "listeners": [{
                "name": "tls-a",
                "port": 16900,
                "protocol": "TLS",
                "hostname": "a.example.com",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{"name": "shared-cert"}]
                }
            }]
        }),
    );
    gw_a.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());

    let mut gw_b = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "ns-b",
        "gw-b",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{
                "name": "tls-b",
                "port": 16900,
                "protocol": "TLS",
                "hostname": "b.example.com",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{"name": "shared-cert", "namespace": "ns-a"}]
                }
            }]
        }),
    );
    gw_b.metadata.creation_timestamp = Some("2026-01-01T00:01:00Z".to_string());

    // Lower-precedence ListenerSet in ns-a attempts to add a diverging cert on port 16900.
    // Precedence arbitration must refuse ONLY this ListenerSet, never withdrawing gw-a or gw-b.
    let mut ls_bad = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "ListenerSet",
        "ns-a",
        "ls-diverging",
        json!({
            "parentRef": { "name": "gw-a" },
            "listeners": [{
                "name": "tls-c",
                "port": 16900,
                "protocol": "TLS",
                "hostname": "c.example.com",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{"name": "other-cert"}]
                }
            }]
        }),
    );
    ls_bad.metadata.creation_timestamp = Some("2026-01-01T00:02:00Z".to_string());

    let route_a = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "ns-a",
        "route-a",
        json!({
            "parentRefs": [{"name": "gw-a", "sectionName": "tls-a"}],
            "hostnames": ["a.example.com"],
            "rules": [{"backendRefs": [{"name": "svc-a", "port": 9001}]}]
        }),
    );
    let route_b = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "ns-b",
        "route-b",
        json!({
            "parentRefs": [{"name": "gw-b", "sectionName": "tls-b"}],
            "hostnames": ["b.example.com"],
            "rules": [{"backendRefs": [{"name": "svc-b", "port": 9002}]}]
        }),
    );
    let route_c = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "ns-a",
        "route-c",
        json!({
            "parentRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "ListenerSet",
                "name": "ls-diverging",
                "sectionName": "tls-c"
            }],
            "hostnames": ["c.example.com"],
            "rules": [{"backendRefs": [{"name": "svc-c", "port": 9003}]}]
        }),
    );

    let objects = vec![
        gateway_class(),
        secret_shared,
        secret_other,
        ref_grant,
        gw_a,
        gw_b,
        ls_bad,
        route_a,
        route_b,
        route_c,
    ];

    let translation = translate_k8s_objects(&objects, options_for_namespace("ns-a"))
        .expect("cluster translation");
    let ns_a_proxies: Vec<_> = translation
        .config
        .proxies
        .iter()
        .filter(|p| p.namespace == "ns-a")
        .collect();
    assert_eq!(
        ns_a_proxies.len(),
        1,
        "gw-a route must survive while diverging ListenerSet route is withheld: {:?}",
        ns_a_proxies
    );
    assert_eq!(ns_a_proxies[0].hosts, vec!["a.example.com"]);

    let ns_b_proxies: Vec<_> = translation
        .config
        .proxies
        .iter()
        .filter(|p| p.namespace == "ns-b")
        .collect();
    assert_eq!(
        ns_b_proxies.len(),
        1,
        "gw-b route must survive: {:?}",
        ns_b_proxies
    );
    assert_eq!(ns_b_proxies[0].hosts, vec!["b.example.com"]);

    let updates = plan_gateway_api_status_updates(
        &objects,
        options_for_namespace("ns-a"),
        &translation.route_conflicts,
    );
    for (gw_name, listener_name) in [("gw-a", "tls-a"), ("gw-b", "tls-b")] {
        let u = updates
            .iter()
            .find(|u| u.kind == "Gateway" && u.name == gw_name)
            .expect("Gateway update");
        let l = u.status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"].as_str() == Some(listener_name))
            .unwrap();
        let conds = l["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conds, "Conflicted")["status"].as_str(),
            Some("False"),
            "{gw_name}/{listener_name} must not be conflicted: {conds:?}"
        );
        assert_eq!(
            find_condition(conds, "Programmed")["status"].as_str(),
            Some("True"),
            "{gw_name}/{listener_name} must stay Programmed: {conds:?}"
        );
    }
    let ls_u = updates
        .iter()
        .find(|u| u.kind == "ListenerSet" && u.name == "ls-diverging")
        .expect("ListenerSet update");
    let ls_l = ls_u.status["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"].as_str() == Some("tls-c"))
        .unwrap();
    let ls_conds = ls_l["conditions"].as_array().unwrap();
    assert_eq!(
        find_condition(ls_conds, "Conflicted")["status"].as_str(),
        Some("True"),
        "diverging ListenerSet must be Conflicted: {ls_conds:?}"
    );
    assert_eq!(
        find_condition(ls_conds, "Programmed")["status"].as_str(),
        Some("False"),
        "diverging ListenerSet must not be Programmed: {ls_conds:?}"
    );
}

#[test]
fn malformed_non_string_and_empty_tls_mode_rejected_on_gateway_and_listenerset() {
    let cert = generate_cert("bad-mode", &["bad.example.com"]);
    let secret = tls_secret("default", "bad-cert", &cert);
    let gw = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "default",
        "bad-mode-gw",
        json!({
            "gatewayClassName": "ferrum",
            "allowedListeners": { "namespaces": { "from": "Same" } },
            "listeners": [
                {
                    "name": "num-mode",
                    "port": 16910,
                    "protocol": "TLS",
                    "hostname": "num.example.com",
                    "tls": { "mode": 123, "certificateRefs": [{"name": "bad-cert"}] }
                },
                {
                    "name": "empty-mode",
                    "port": 16911,
                    "protocol": "TLS",
                    "hostname": "empty.example.com",
                    "tls": { "mode": "", "certificateRefs": [{"name": "bad-cert"}] }
                },
                {
                    "name": "ok-http",
                    "port": 16912,
                    "protocol": "HTTP"
                }
            ]
        }),
    );
    let ls = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "ListenerSet",
        "default",
        "bad-mode-ls",
        json!({
            "parentRef": { "name": "bad-mode-gw" },
            "listeners": [
                {
                    "name": "ls-num-mode",
                    "port": 16913,
                    "protocol": "TLS",
                    "hostname": "lsnum.example.com",
                    "tls": { "mode": 456, "certificateRefs": [{"name": "bad-cert"}] }
                },
                {
                    "name": "ls-empty-mode",
                    "port": 16914,
                    "protocol": "TLS",
                    "hostname": "lsempty.example.com",
                    "tls": { "mode": "", "certificateRefs": [{"name": "bad-cert"}] }
                }
            ]
        }),
    );
    let route = k8s_obj(
        "gateway.networking.k8s.io/v1",
        "TLSRoute",
        "default",
        "bad-route",
        json!({
            "parentRefs": [
                {"name": "bad-mode-gw", "sectionName": "num-mode"},
                {"name": "bad-mode-gw", "sectionName": "empty-mode"},
                {"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "bad-mode-ls", "sectionName": "ls-num-mode"},
                {"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "bad-mode-ls", "sectionName": "ls-empty-mode"}
            ],
            "rules": [{"backendRefs": [{"name": "svc", "port": 9000}]}]
        }),
    );
    let objects = vec![gateway_class(), secret, gw, ls, route];
    let (translation, _skipped) =
        translate_k8s_objects_collecting_skips(&objects, options()).expect("translation succeeds");
    assert!(
        translation.config.proxies.is_empty(),
        "malformed tls.mode listeners must not materialize proxies: {:?}",
        translation.config.proxies
    );

    let updates =
        plan_gateway_api_status_updates(&objects, options(), &translation.route_conflicts);
    let gw_update = updates
        .iter()
        .find(|u| u.kind == "Gateway" && u.name == "bad-mode-gw")
        .unwrap();
    for lname in ["num-mode", "empty-mode"] {
        let l = gw_update.status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"].as_str() == Some(lname))
            .unwrap();
        let conds = l["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conds, "Accepted")["status"].as_str(),
            Some("False")
        );
        assert_eq!(
            find_condition(conds, "Programmed")["status"].as_str(),
            Some("False")
        );
    }
    let ls_update = updates
        .iter()
        .find(|u| u.kind == "ListenerSet" && u.name == "bad-mode-ls")
        .unwrap();
    for lname in ["ls-num-mode", "ls-empty-mode"] {
        let l = ls_update.status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"].as_str() == Some(lname))
            .unwrap();
        let conds = l["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conds, "Accepted")["status"].as_str(),
            Some("False")
        );
        assert_eq!(
            find_condition(conds, "Programmed")["status"].as_str(),
            Some("False")
        );
    }
}

#[tokio::test]
async fn live_passthrough_to_terminate_reload_and_legacy_alpn_preservation() {
    ensure_crypto_provider();
    let (legacy_backend_port, legacy_accepts, _legacy_backend) =
        spawn_tagged_tcp_echo("LEGACY").await;
    let (gw_backend_port, gw_accepts, _gw_backend) = spawn_tagged_tcp_echo("GWTERM").await;
    let legacy_listen_port = reserve_future_tcp_port()
        .expect("reserve legacy port")
        .drop_and_take_port();
    let gw_listen_port = reserve_future_tcp_port()
        .expect("reserve gwapi port")
        .drop_and_take_port();

    let dir = TempDir::new().expect("temp dir");
    let cert_v1 = generate_cert("v1", &["svc.example.com"]);
    let cert_v2 = generate_cert("v2", &["svc.example.com"]);
    let v1_crt = dir.path().join("v1.crt");
    let v1_key = dir.path().join("v1.key");
    let v2_crt = dir.path().join("v2.crt");
    let v2_key = dir.path().join("v2.key");
    std::fs::write(&v1_crt, &cert_v1.cert_pem).unwrap();
    std::fs::write(&v1_key, &cert_v1.key_pem).unwrap();
    std::fs::write(&v2_crt, &cert_v2.cert_pem).unwrap();
    std::fs::write(&v2_key, &cert_v2.key_pem).unwrap();

    let tls_policy = TlsPolicy::from_env_config(&EnvConfig::default()).expect("tls policy");
    let build_tls = |crt: &std::path::Path, key: &std::path::Path| {
        load_gateway_multi_cert_tls_config(
            &[GatewayCertificateInput {
                cert_source: crt.to_string_lossy().into_owned(),
                key_source: key.to_string_lossy().into_owned(),
                hostname: Some("svc.example.com".to_string()),
                identity: "default/gw/tls".to_string(),
                is_default: true,
            }],
            None,
            None,
            &tls_policy,
            30,
            30,
            &[],
        )
        .expect("tls config")
    };
    let tls_v1 = build_tls(&v1_crt, &v1_key);
    let tls_v2 = build_tls(&v2_crt, &v2_key);

    let make_proxy =
        |id: &str, listen_port: u16, backend_port: u16, frontend_tls: bool, passthrough: bool| {
            serde_json::from_value::<Proxy>(json!({
                "id": id,
                "name": id,
                "listen_port": listen_port,
                "backend_scheme": "tcp",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "frontend_tls": frontend_tls,
                "passthrough": passthrough,
            }))
            .expect("valid test Proxy")
        };

    // Initial config:
    // - `legacy-tcp-tls`: native non-SNI terminating TCP proxy (must preserve HTTP ALPN `h2`).
    // - `gwapi-l4-live`: starts in Passthrough mode (frontend_tls=false, passthrough=true).
    let mut initial_cfg = GatewayConfig {
        proxies: vec![
            make_proxy(
                "legacy-tcp-tls",
                legacy_listen_port,
                legacy_backend_port,
                true,
                false,
            ),
            make_proxy(
                "gwapi-l4-live",
                gw_listen_port,
                gw_backend_port,
                false,
                true,
            ),
        ],
        ..Default::default()
    };
    initial_cfg.resolve_dispatch_kind();

    let config_arc = Arc::new(ArcSwap::from_pointee(initial_cfg.clone()));
    let dns_cache = DnsCache::new(DnsConfig::default());
    let lb_cache = Arc::new(LoadBalancerCache::new(&initial_cfg));
    let consumer_index = Arc::new(ConsumerIndex::new(&initial_cfg.consumers));
    let plugin_cache = Arc::new(PluginCache::new(&initial_cfg).expect("plugin cache"));
    let request_epoch = Arc::new(RequestEpochStore::from_runtime_parts(
        initial_cfg.clone(),
        &plugin_cache,
        &consumer_index,
        &lb_cache,
    ));
    let cb_cache = Arc::new(CircuitBreakerCache::new());

    let manager = StreamListenerManager::new(
        "127.0.0.1".parse::<IpAddr>().unwrap(),
        Arc::clone(&config_arc),
        dns_cache,
        Arc::clone(&request_epoch),
        cb_cache,
        Some(tls_v1.clone()),
        false,
        None,
        30,
        30,
        5,
        10_000,
        10,
        None,
        Arc::new(Vec::new()),
        Arc::new(AdaptiveBufferTracker::new(
            true, true, 300, 8192, 262_144, 65_536, 6000,
        )),
        64,
        false,
        2048,
        1,
        256,
        Arc::new(OverloadState::new()),
        false,
        false,
        false,
        0,
        false,
        false,
        Arc::new(TrustedProxies::none()),
    );
    assert!(manager.reconcile().await.is_empty());
    manager
        .wait_until_started(Duration::from_secs(5))
        .await
        .expect("initial listeners started");

    // 1. Legacy non-SNI terminating TCP listener preserves `h2` ALPN before and after TLS swap.
    let (leaf1, alpn1, reply1) = tls_roundtrip(
        legacy_listen_port,
        Some("svc.example.com"),
        vec![b"h2".to_vec()],
        b"hello-legacy-1",
    )
    .await
    .expect("legacy TLS listener must negotiate h2");
    assert_eq!(leaf1, cert_v1.der);
    assert_eq!(alpn1.as_deref(), Some(b"h2".as_slice()));
    assert_eq!(reply1, b"LEGACY:hello-legacy-1");

    manager.swap_frontend_tls_config(Some(tls_v2.clone()));
    let (leaf2, alpn2, reply2) = tls_roundtrip(
        legacy_listen_port,
        Some("svc.example.com"),
        vec![b"h2".to_vec()],
        b"hello-legacy-2",
    )
    .await
    .expect("legacy TLS listener must keep h2 ALPN after cert rotation");
    assert_eq!(leaf2, cert_v2.der);
    assert_eq!(alpn2.as_deref(), Some(b"h2".as_slice()));
    assert_eq!(reply2, b"LEGACY:hello-legacy-2");
    assert_eq!(legacy_accepts.load(Ordering::SeqCst), 2);

    // 2. Flip `gwapi-l4-live` in-place from Passthrough -> Terminate in config + request_epoch
    //    WITHOUT calling `manager.reconcile()` yet!
    let mut reloaded_cfg = GatewayConfig {
        proxies: vec![
            make_proxy(
                "legacy-tcp-tls",
                legacy_listen_port,
                legacy_backend_port,
                true,
                false,
            ),
            make_proxy(
                "gwapi-l4-live",
                gw_listen_port,
                gw_backend_port,
                true,
                false,
            ),
        ],
        ..Default::default()
    };
    reloaded_cfg.resolve_dispatch_kind();
    let lb_cache_2 = Arc::new(LoadBalancerCache::new(&reloaded_cfg));
    let consumer_index_2 = Arc::new(ConsumerIndex::new(&reloaded_cfg.consumers));
    let plugin_cache_2 = Arc::new(PluginCache::new(&reloaded_cfg).expect("plugin cache 2"));
    config_arc.store(Arc::new(reloaded_cfg.clone()));
    request_epoch
        .republish_from_runtime_parts_for_test(
            reloaded_cfg,
            &plugin_cache_2,
            &consumer_index_2,
            &lb_cache_2,
        )
        .expect("republish epoch");

    // Pre-reconcile window: running passthrough listener has no TLS config, but the active
    // epoch now marks `gwapi-l4-live` as terminating TLS -> MUST fail closed, never forward
    // plaintext to the backend.
    let mut pre_reconcile = TcpStream::connect(("127.0.0.1", gw_listen_port))
        .await
        .expect("connect during pre-reconcile window");
    pre_reconcile
        .write_all(b"plaintext-during-reload")
        .await
        .expect("write plaintext");
    let mut pre_resp = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        pre_reconcile.read_to_end(&mut pre_resp),
    )
    .await
    .expect("pre-reconcile connection must close promptly");
    assert!(
        pre_resp.is_empty(),
        "pre-reconcile passthrough->terminate window must fail closed, got {:?}",
        pre_resp
    );
    assert_eq!(gw_accepts.load(Ordering::SeqCst), 0);

    // 3. Reconcile spawns the terminating Gateway API listener (disable_alpn=true).
    //    Custom non-HTTP ALPN must now succeed and present cert_v2.
    assert!(manager.reconcile().await.is_empty());
    manager
        .wait_until_started(Duration::from_secs(5))
        .await
        .expect("reconciled listeners started");
    let (gw_leaf, gw_alpn, gw_reply) = tls_roundtrip(
        gw_listen_port,
        Some("svc.example.com"),
        vec![b"custom-proto/1".to_vec()],
        b"hello-gw",
    )
    .await
    .expect("post-reconcile Gateway API terminating listener must accept custom ALPN");
    assert_eq!(gw_leaf, cert_v2.der);
    assert_eq!(gw_alpn, None);
    assert_eq!(gw_reply, b"GWTERM:hello-gw");
    assert_eq!(gw_accepts.load(Ordering::SeqCst), 1);

    // 4. Withdrawing frontend TLS (stream-only DP cert withdrawal) fails closed immediately.
    manager.swap_frontend_tls_config(None);
    let withdrawn = tls_roundtrip(
        gw_listen_port,
        Some("svc.example.com"),
        Vec::new(),
        b"after-withdraw",
    )
    .await;
    assert!(
        withdrawn.is_err(),
        "withdrawn frontend TLS config must fail closed: {withdrawn:?}"
    );
    assert_eq!(gw_accepts.load(Ordering::SeqCst), 1);

    manager.shutdown_all().await;
}
