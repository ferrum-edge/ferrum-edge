//! Translation, status, conflict-arbitration, and live multi-certificate
//! data-path integration tests for Gateway API `TLSRoute` Terminate mode
//! (`TLSRouteModeTerminate`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Once};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use ferrum_edge::adaptive_buffer::AdaptiveBufferTracker;
use ferrum_edge::circuit_breaker::CircuitBreakerCache;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, GatewayConfig};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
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

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
    .with_source_namespaces(Vec::new())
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

async fn spawn_tagged_tcp_echo(tag: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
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
    (port, handle)
}

#[tokio::test]
async fn tlsroute_terminate_live_multi_cert_sni_routing_and_non_http_alpn() {
    ensure_crypto_provider();
    let (alpha_port, _alpha_backend) = spawn_tagged_tcp_echo("ALPHA").await;
    let (beta_port, _beta_backend) = spawn_tagged_tcp_echo("BETA").await;
    let listen_port = reserve_future_tcp_port()
        .expect("reserve listener port")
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

    // Translate real Gateway API resources for two Terminate listeners sharing one port.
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
                    "port": listen_port,
                    "protocol": "TLS",
                    "hostname": "alpha.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "alpha-tls"}]
                    }
                },
                {
                    "name": "beta",
                    "port": listen_port,
                    "protocol": "TLS",
                    "hostname": "beta.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "beta-tls"}]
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
            "parentRefs": [{"name": "live-tls-gw", "sectionName": "alpha"}],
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

    let translation = translate_k8s_objects(
        &[
            gateway_class(),
            secret_a,
            secret_b,
            gateway,
            route_a,
            route_b,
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
    // StreamListenerManager must derive an ALPN-free companion config so arbitrary
    // non-HTTP ALPN proposals succeed on terminating TCP/TLS listeners.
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
        // Deliberately enable plaintext fallback to prove terminating TLS listeners
        // still fail closed on non-TLS clients.
        true,
        Arc::new(TrustedProxies::none()),
    );

    // Verify snapshot_frontend_tls_config preserves Arc pointer identity.
    let snapped = manager
        .snapshot_frontend_tls_config()
        .expect("frontend TLS snapshot present");
    assert!(Arc::ptr_eq(&snapped, &multi_cert_tls));

    let failures = manager.reconcile().await;
    assert!(
        failures.is_empty(),
        "terminating SNI stream listener must bind cleanly: {failures:?}"
    );
    manager
        .wait_until_started(Duration::from_secs(5))
        .await
        .expect("listener started");

    // Helper: connect with TLS, optional custom ALPN, send payload, verify leaf cert + echoed reply.
    async fn tls_roundtrip(
        listen_port: u16,
        server_name: &str,
        alpn: Vec<Vec<u8>>,
        payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), std::io::Error> {
        let mut client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ferrum_edge::tls::NoVerifier))
            .with_no_client_auth();
        client_cfg.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(("127.0.0.1", listen_port)).await?;
        let name = ServerName::try_from(server_name.to_string()).expect("valid server name");
        let mut tls = connector.connect(name, tcp).await?;
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default();
        tls.write_all(payload).await?;
        tls.shutdown().await?;
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await?;
        Ok((leaf, resp))
    }

    // 1. Alpha with custom non-HTTP ALPN: must succeed, present alpha cert, and reach ALPHA backend.
    let (leaf_a, reply_a) = tls_roundtrip(
        listen_port,
        "alpha.example.com",
        vec![b"custom-db/1".to_vec()],
        b"ping-a",
    )
    .await
    .expect("alpha TLS termination must succeed even with custom non-HTTP ALPN");
    assert_eq!(leaf_a, alpha_cert.der);
    assert_eq!(reply_a, b"ALPHA:ping-a");

    // 2. Beta with no ALPN: must succeed, present beta cert, and reach BETA backend.
    let (leaf_b, reply_b) = tls_roundtrip(listen_port, "beta.example.com", Vec::new(), b"ping-b")
        .await
        .expect("beta TLS termination must succeed");
    assert_eq!(leaf_b, beta_cert.der);
    assert_eq!(reply_b, b"BETA:ping-b");

    // 3. Unmatched SNI must fail closed before handshake/backend dial.
    let unknown_result =
        tls_roundtrip(listen_port, "unknown.example.com", Vec::new(), b"ping-u").await;
    assert!(
        unknown_result.is_err(),
        "unmatched SNI must be refused fail closed: {unknown_result:?}"
    );

    // 4. Plaintext client on a terminating TLS listener must fail closed even when
    //    `stream_sni_plaintext_fallback = true`.
    let mut plain = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .expect("tcp connect");
    plain
        .write_all(b"GET / HTTP/1.1\r\nHost: alpha.example.com\r\n\r\n")
        .await
        .expect("write plaintext");
    let mut plain_resp = Vec::new();
    let read_res = tokio::time::timeout(Duration::from_secs(3), plain.read_to_end(&mut plain_resp))
        .await
        .expect("plaintext connection must close promptly");
    assert!(
        plain_resp.is_empty(),
        "plaintext client on terminating TLS listener must receive no backend bytes (got {:?}, res={:?})",
        plain_resp,
        read_res
    );

    manager.shutdown_all().await;
}
