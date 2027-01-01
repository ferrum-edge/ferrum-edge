//! `POST /batch` is all-or-nothing (issue #2401).
//!
//! The endpoint installs a validated dependency graph — consumers and upstreams,
//! then proxies, then plugin configs, then the proxy↔plugin associations. It used
//! to persist each family (and each bounded chunk inside a family) in its own
//! transaction, so a later failure left the earlier families durable and returned
//! `207 Multi-Status`. A retry then conflicted on the resources that had already
//! landed.
//!
//! These tests drive the SQL backend through a deterministic fault at **every**
//! dependency phase and **after a chunk boundary** inside every chunked phase,
//! and assert that nothing from the request survives — then that an unchanged
//! retry succeeds. The natural failure (a duplicate upstream) is covered too,
//! since that is the reproduction in the issue.
//!
//! Fault injection is keyed per namespace, so every test owns a unique namespace
//! and cannot perturb the others sharing this process.

use crate::scaffolding::port_registry::TestSocket;

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    AtomicBatchFault, AtomicBatchPhase, set_atomic_batch_chunk_size_for_test,
    set_atomic_batch_fault_for_test,
};
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::{
    admin::{
        AdminState,
        jwt_auth::{JwtConfig, JwtManager},
        serve_admin_on_listener,
    },
    config::{
        db_backend::{BatchConfigWriteMode, UniqueValue},
        db_loader::{DatabaseStore, DbPoolConfig},
        types::Consumer,
    },
};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tempfile::TempDir;

const JWT_SECRET: &str = "test-secret-key-for-batch-atomicity-32chars";
const JWT_ISSUER: &str = "test-ferrum-edge";

fn jwt_manager() -> JwtManager {
    JwtManager::new(JwtConfig {
        secret: JWT_SECRET.to_string(),
        issuer: JWT_ISSUER.to_string(),
        audience: None,
        max_ttl_seconds: 3600,
        algorithm: jsonwebtoken::Algorithm::HS256,
    })
}

fn admin_token() -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": JWT_ISSUER,
        "sub": "batch-atomicity-admin",
        "role": "admin",
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn test_pool_config() -> DbPoolConfig {
    DbPoolConfig {
        max_connections: 4,
        min_connections: 0,
        acquire_timeout_seconds: 5,
        idle_timeout_seconds: 60,
        max_lifetime_seconds: 300,
        connect_timeout_seconds: 5,
        statement_timeout_seconds: 0,
    }
}

async fn make_store(dir: &TempDir) -> DatabaseStore {
    let db_path = dir
        .path()
        .join(format!("batch-atomicity-{}.db", uuid::Uuid::new_v4()));
    let url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    DatabaseStore::connect_with_pool_config("sqlite", &url, test_pool_config())
        .await
        .expect("connect sqlite store")
}

fn admin_state(db: DatabaseStore) -> AdminState {
    AdminState {
        db: Some(Arc::new(db)),
        jwt_manager: jwt_manager(),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: true,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
        cached_db_health: Arc::new(ArcSwap::new(Arc::new(None))),
        db_health_refresh: Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    }
}

async fn start_admin(state: AdminState) -> (String, tokio::sync::watch::Sender<bool>) {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener = tokio::net::TcpListener::bind_test(addr).await.unwrap();
    let actual = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_admin_on_listener(
            listener,
            state,
            shutdown_rx,
            None,
            ferrum_edge::admin::AdminConnLimiter::unlimited(),
        )
        .await;
    });
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(actual).await.is_ok() {
            return (format!("http://{}", actual), shutdown_tx);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("admin listener at {} never became ready", actual);
}

async fn post_ns(base: &str, path: &str, namespace: &str, body: &Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .bearer_auth(admin_token())
        .header("X-Ferrum-Namespace", namespace)
        .json(body)
        .send()
        .await
        .expect("POST request");
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body)
}

async fn get_ns(base: &str, path: &str, namespace: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(format!("{base}{path}"))
        .bearer_auth(admin_token())
        .header("X-Ferrum-Namespace", namespace)
        .send()
        .await
        .expect("GET request");
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body)
}

/// A graph that exercises every dependency phase: consumers and upstreams with
/// no dependencies, proxies referencing an in-batch upstream, a proxy-scoped
/// plugin config referencing an in-batch proxy, and an explicit proxy→plugin
/// association so the association phase has real work.
///
/// `id_prefix` must be unique per phase iteration inside one shared SQLite
/// store. Upstream/proxy/plugin primary keys are global (`id` alone), so
/// reusing the same ids across namespaces collides on retry after an earlier
/// phase's successful commit — exactly the false `409` these tests were
/// trapping as an atomicity failure.
fn graph_payload(count: usize, id_prefix: &str) -> Value {
    let consumers: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "id": format!("{id_prefix}-consumer-{index}"),
                "username": format!("{id_prefix}-user-{index}"),
            })
        })
        .collect();
    let upstreams: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "id": format!("{id_prefix}-upstream-{index}"),
                "name": format!("{id_prefix}-upstream-name-{index}"),
                "targets": [{"host": "10.0.0.10", "port": 8080, "weight": 100}],
                "algorithm": "round_robin",
            })
        })
        .collect();
    let proxies: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "id": format!("{id_prefix}-proxy-{index}"),
                "name": format!("{id_prefix}-proxy-name-{index}"),
                "listen_path": format!("/{id_prefix}/{index}"),
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
                "upstream_id": format!("{id_prefix}-upstream-{index}"),
                "plugins": [{
                    "plugin_config_id": format!("{id_prefix}-plugin-{index}"),
                }],
            })
        })
        .collect();
    let plugin_configs: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "id": format!("{id_prefix}-plugin-{index}"),
                "plugin_name": "request_size_limiting",
                "scope": "proxy",
                "proxy_id": format!("{id_prefix}-proxy-{index}"),
                "enabled": true,
                "config": {"max_bytes": 1048576},
            })
        })
        .collect();
    json!({
        "consumers": consumers,
        "upstreams": upstreams,
        "proxies": proxies,
        "plugin_configs": plugin_configs,
    })
}

/// Every list endpoint the batch could have written must be empty for this
/// namespace. `/backup` is used rather than four list calls so a resource that
/// landed without a matching change record is still visible.
async fn assert_namespace_empty(base: &str, namespace: &str, context: &str) {
    let (status, body) = get_ns(base, "/backup", namespace).await;
    assert_eq!(status, 200, "{context}: backup read failed: {body:?}");
    for family in ["proxies", "consumers", "plugin_configs", "upstreams"] {
        let items = body[family].as_array().map(Vec::len).unwrap_or(0);
        assert_eq!(
            items, 0,
            "{context}: {family} survived a failed atomic batch: {body:?}"
        );
    }
}

async fn assert_graph_present(base: &str, namespace: &str, count: usize, context: &str) {
    let (status, body) = get_ns(base, "/backup", namespace).await;
    assert_eq!(status, 200, "{context}: backup read failed: {body:?}");
    for family in ["proxies", "consumers", "plugin_configs", "upstreams"] {
        let items = body[family].as_array().map(Vec::len).unwrap_or(0);
        assert_eq!(
            items, count,
            "{context}: expected {count} {family} after a committed atomic batch: {body:?}"
        );
    }
    // The association phase is the last write in the transaction; a committed
    // graph must carry it.
    let proxies = body["proxies"].as_array().expect("proxies array");
    for proxy in proxies {
        let plugins = proxy["plugins"].as_array().map(Vec::len).unwrap_or(0);
        assert_eq!(
            plugins, 1,
            "{context}: committed proxy lost its plugin association: {proxy:?}"
        );
    }
}

/// Every phase, faulted before it writes anything: nothing durable, and the
/// unchanged payload still applies cleanly afterwards.
#[tokio::test]
async fn every_dependency_phase_fault_leaves_nothing_durable_and_retries_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;

    let phases = [
        ("consumers", AtomicBatchPhase::Consumers),
        ("upstreams", AtomicBatchPhase::Upstreams),
        ("proxies", AtomicBatchPhase::Proxies),
        ("plugin_configs", AtomicBatchPhase::PluginConfigs),
        (
            "proxy_plugin_associations",
            AtomicBatchPhase::ProxyPluginAssociations,
        ),
        (
            "admission_revalidation",
            AtomicBatchPhase::AdmissionRevalidation,
        ),
        ("commit", AtomicBatchPhase::Commit),
    ];

    for (label, phase) in phases {
        let namespace = format!("atomic-phase-{label}");
        set_atomic_batch_fault_for_test(&namespace, Some(AtomicBatchFault::new(phase, 0)));

        let payload = graph_payload(2, &format!("phase-{label}"));
        let (status, body) = post_ns(&base, "/batch", &namespace, &payload).await;
        assert_eq!(
            status, 503,
            "phase {label}: a faulted atomic batch must not report success: {body:?}"
        );
        assert!(
            body.get("created").is_none(),
            "phase {label}: a failed atomic batch must not report created counts: {body:?}"
        );
        assert_eq!(
            body["rollback"], "not_needed",
            "phase {label}: atomicity means there is nothing to roll back: {body:?}"
        );
        assert_namespace_empty(&base, &namespace, &format!("phase {label}")).await;

        // Idempotent retry: the identical payload applies once the injected
        // failure is gone, because the failed attempt left no conflicting rows.
        set_atomic_batch_fault_for_test(&namespace, None);
        let (status, body) = post_ns(&base, "/batch", &namespace, &payload).await;
        assert_eq!(
            status, 201,
            "phase {label}: retry after an atomic failure must succeed: {body:?}"
        );
        assert_eq!(body["created"]["consumers"], 2);
        assert_eq!(body["created"]["upstreams"], 2);
        assert_eq!(body["created"]["proxies"], 2);
        assert_eq!(body["created"]["plugin_configs"], 2);
        assert_graph_present(&base, &namespace, 2, &format!("phase {label} retry")).await;
    }
}

/// A failure *after* a chunk boundary is the case the old chunk-per-transaction
/// design could not roll back. Chunks are shrunk to 2 so a 3-record family
/// crosses a boundary, then the fault trips after the first completed chunk.
#[tokio::test]
async fn fault_after_chunk_boundary_leaves_nothing_durable_and_retries_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;

    let phases = [
        ("consumers", AtomicBatchPhase::Consumers),
        ("upstreams", AtomicBatchPhase::Upstreams),
        ("proxies", AtomicBatchPhase::Proxies),
        ("plugin_configs", AtomicBatchPhase::PluginConfigs),
        (
            "proxy_plugin_associations",
            AtomicBatchPhase::ProxyPluginAssociations,
        ),
    ];

    for (label, phase) in phases {
        let namespace = format!("atomic-chunk-{label}");
        set_atomic_batch_chunk_size_for_test(&namespace, Some(2));
        set_atomic_batch_fault_for_test(&namespace, Some(AtomicBatchFault::new(phase, 1)));

        // 3 records per family with a chunk size of 2: the first chunk of the
        // faulted phase completes, the second never runs.
        let payload = graph_payload(3, &format!("chunk-{label}"));
        let (status, body) = post_ns(&base, "/batch", &namespace, &payload).await;
        assert_eq!(
            status, 503,
            "phase {label}: a post-chunk-boundary fault must not report success: {body:?}"
        );
        assert_namespace_empty(
            &base,
            &namespace,
            &format!("phase {label} after chunk boundary"),
        )
        .await;

        set_atomic_batch_fault_for_test(&namespace, None);
        let (status, body) = post_ns(&base, "/batch", &namespace, &payload).await;
        assert_eq!(
            status, 201,
            "phase {label}: retry after a post-chunk-boundary failure must succeed: {body:?}"
        );
        assert_graph_present(&base, &namespace, 3, &format!("phase {label} chunk retry")).await;
        set_atomic_batch_chunk_size_for_test(&namespace, None);
    }
}

/// The reproduction from issue #2401: a new consumer ahead of an upstream whose
/// ID already exists. The consumer used to be committed and the response used to
/// be `207`; now the whole graph is refused with `409` and the namespace is
/// untouched, so the identical retry is not poisoned by a half-applied batch.
#[tokio::test]
async fn duplicate_resource_rejects_whole_graph_without_committing_earlier_families() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let namespace = "atomic-duplicate";

    let (status, body) = post_ns(
        &base,
        "/upstreams",
        namespace,
        &json!({
            "id": "atomic-duplicate-upstream",
            "name": "atomic-duplicate-upstream",
            "targets": [{"host": "10.0.0.10", "port": 8080, "weight": 100}],
            "algorithm": "round_robin",
        }),
    )
    .await;
    assert_eq!(status, 201, "upstream seed failed: {body:?}");

    let batch = json!({
        "consumers": [{
            "id": "atomic-duplicate-consumer",
            "username": "atomic-duplicate-user",
        }],
        "upstreams": [{
            "id": "atomic-duplicate-upstream",
            "name": "atomic-duplicate-upstream-again",
            "targets": [{"host": "10.0.0.11", "port": 8080, "weight": 100}],
            "algorithm": "round_robin",
        }],
    });
    let (status, body) = post_ns(&base, "/batch", namespace, &batch).await;
    assert_eq!(
        status, 409,
        "a duplicate inside the graph must reject the whole graph: {body:?}"
    );
    assert!(
        body.get("created").is_none(),
        "a rejected graph must not report created counts: {body:?}"
    );

    let (status, consumer) = get_ns(&base, "/consumers/atomic-duplicate-consumer", namespace).await;
    assert_eq!(
        status, 404,
        "the consumer ahead of the duplicate must not survive: {consumer:?}"
    );

    // No `batch_create` audit event: nothing was created, so there is no
    // mutation to attribute.
    let (status, audit) = get_ns(
        &base,
        "/audit?resource_type=gateway_config&action=batch_create",
        namespace,
    )
    .await;
    assert_eq!(status, 200, "audit read failed: {audit:?}");
    assert_eq!(
        audit["total"], 0,
        "a fully rejected batch must not write a batch_create audit event: {audit:?}"
    );

    // Retry is idempotent once the caller fixes the duplicate.
    let fixed = json!({
        "consumers": [{
            "id": "atomic-duplicate-consumer",
            "username": "atomic-duplicate-user",
        }],
        "upstreams": [{
            "id": "atomic-duplicate-upstream-2",
            "name": "atomic-duplicate-upstream-2",
            "targets": [{"host": "10.0.0.11", "port": 8080, "weight": 100}],
            "algorithm": "round_robin",
        }],
    });
    let (status, body) = post_ns(&base, "/batch", namespace, &fixed).await;
    assert_eq!(status, 201, "corrected retry must succeed: {body:?}");
    assert_eq!(body["created"]["consumers"], 1);
    assert_eq!(body["created"]["upstreams"], 1);
}

/// A committed graph writes exactly one `batch_create` audit event, and the
/// per-family counts in the diff describe the whole graph.
#[tokio::test]
async fn committed_graph_writes_one_audit_event_with_full_counts() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let namespace = "atomic-audit";

    let (status, body) = post_ns(&base, "/batch", namespace, &graph_payload(2, "audit")).await;
    assert_eq!(status, 201, "atomic batch failed: {body:?}");

    let mut audit = json!({});
    for _ in 0..100 {
        let (status, current) = get_ns(
            &base,
            "/audit?resource_type=gateway_config&action=batch_create",
            namespace,
        )
        .await;
        audit = current;
        if status == 200 && audit["total"].as_u64() == Some(1) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(audit["total"], 1, "audit events: {audit:?}");
    let event = &audit["items"].as_array().expect("audit items")[0];
    assert_eq!(event["action"], "batch_create");
    assert_eq!(event["diff"]["after"]["consumers"], 2);
    assert_eq!(event["diff"]["after"]["upstreams"], 2);
    assert_eq!(event["diff"]["after"]["proxies"], 2);
    assert_eq!(event["diff"]["after"]["plugin_configs"], 2);
}

fn plain_consumers(count: usize, id_prefix: &str) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({
                "id": format!("{id_prefix}-consumer-{index:04}"),
                "username": format!("{id_prefix}-user-{index:04}"),
            })
        })
        .collect()
}

fn plain_proxies(count: usize, id_prefix: &str) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({
                "id": format!("{id_prefix}-proxy-{index:04}"),
                "listen_path": format!("/{id_prefix}/{index:04}"),
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
            })
        })
        .collect()
}

fn named_upstream(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "targets": [{"host": "10.0.0.10", "port": 8080, "weight": 100}],
        "algorithm": "round_robin",
    })
}

async fn conflict_message(base: &str, path: &str, namespace: &str, body: &Value) -> String {
    let (status, response) = post_ns(base, path, namespace, body).await;
    assert_eq!(status, 409, "{path} must conflict: {response:?}");
    response["error"]
        .as_str()
        .expect("conflict message")
        .to_string()
}

/// Conflicts with stored resources are found by bulk reads (issue #8262), but
/// the item reported and its wording are the ones an item-by-item pass gives:
/// the first conflicting item in payload order, consumers before proxies before
/// upstreams, identity before credentials, and route before name. The payload
/// is larger than one bulk read, and the conflicts sit on both sides of it.
#[tokio::test]
async fn batch_reports_the_first_stored_conflict_in_payload_order_across_bulk_reads() {
    const COUNT: usize = 510;
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let namespace = "bulk-conflicts";
    let key = "seed-key-0123456789abcdef0123456789";
    let seeds = [
        (
            "/consumers",
            json!({
                "id": "seed-consumer",
                "username": "seed-user",
                "custom_id": "seed-custom",
                "credentials": {"keyauth": [{"key": key}]},
            }),
        ),
        (
            "/proxies",
            json!({
                "id": "seed-proxy",
                "name": "seed-proxy-name",
                "listen_path": "/seed",
                "hosts": ["*.seed.test"],
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
            }),
        ),
        (
            "/proxies",
            json!({
                "id": "seed-host-only-proxy",
                "hosts": ["*.host-only.test"],
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
            }),
        ),
        (
            "/upstreams",
            named_upstream("seed-upstream", "seed-upstream-name"),
        ),
    ];
    for (path, seed) in &seeds {
        let (status, body) = post_ns(&base, path, namespace, seed).await;
        assert_eq!(status, 201, "seed {path} failed: {body:?}");
    }

    let mut consumers = plain_consumers(COUNT, "bulk");
    let mut proxies = plain_proxies(COUNT, "bulk");
    let mut upstreams: Vec<Value> = (0..COUNT)
        .map(|index| {
            named_upstream(
                &format!("bulk-upstream-{index:04}"),
                &format!("bulk-upstream-name-{index:04}"),
            )
        })
        .collect();

    // Each step adds a conflict that the item-by-item order reaches earlier
    // than every conflict already in the payload.
    let steps = [
        ("/upstreams", 505),
        ("/proxies", 505),
        // Same item: its route is checked before its name.
        ("/proxies-route", 505),
        ("/proxies-host-only", 7),
        ("/consumers-late", 505),
        ("/consumers-key", 20),
        // Same item: its identity is checked before its credentials.
        ("/consumers-identity", 20),
    ];

    let mut seen = Vec::new();
    for (step, index) in steps {
        let (path, item) = match step {
            "/upstreams" => {
                upstreams[index]["name"] = json!("seed-upstream-name");
                ("/upstreams", upstreams[index].clone())
            }
            "/proxies" => {
                proxies[index]["name"] = json!("seed-proxy-name");
                ("/proxies", proxies[index].clone())
            }
            "/proxies-route" => {
                proxies[index]["listen_path"] = json!("/seed");
                proxies[index]["hosts"] = json!(["api.seed.test"]);
                ("/proxies", proxies[index].clone())
            }
            "/proxies-host-only" => {
                let proxy = proxies[index].as_object_mut().unwrap();
                proxy.remove("listen_path");
                proxy.insert("hosts".to_string(), json!(["api.host-only.test"]));
                ("/proxies", proxies[index].clone())
            }
            "/consumers-late" => {
                consumers[index]["username"] = json!("seed-custom");
                ("/consumers", consumers[index].clone())
            }
            "/consumers-key" => {
                consumers[index]["credentials"] = json!({"keyauth": [{"key": key}]});
                ("/consumers", consumers[index].clone())
            }
            "/consumers-identity" => {
                consumers[index]["custom_id"] = json!("seed-user");
                ("/consumers", consumers[index].clone())
            }
            other => panic!("unknown step {other}"),
        };
        let expected = conflict_message(&base, path, namespace, &item).await;
        let batch = json!({
            "consumers": &consumers,
            "proxies": &proxies,
            "upstreams": &upstreams,
        });
        let reported = conflict_message(&base, "/batch", namespace, &batch).await;
        assert_eq!(reported, expected, "step {step}");
        seen.push(reported);
    }
    // The route conflicts share one message; every other step has its own.
    seen.dedup();
    assert_eq!(seen.len(), 6, "{seen:?}");

    // The same names and routes are free in another namespace, and a stored
    // route with other hosts does not conflict.
    let (status, body) = post_ns(
        &base,
        "/batch",
        "bulk-conflicts-other",
        &json!({
            "consumers": plain_consumers(COUNT, "other")
                .into_iter()
                .enumerate()
                .map(|(index, mut consumer)| {
                    if index == 505 {
                        consumer["username"] = json!("seed-user");
                    }
                    consumer
                })
                .collect::<Vec<_>>(),
        }),
    )
    .await;
    assert_eq!(status, 201, "{body:?}");
    let (status, body) = post_ns(
        &base,
        "/batch",
        namespace,
        &json!({
            "proxies": [{
                "id": "distinct-host-proxy",
                "listen_path": "/seed",
                "hosts": ["other.test"],
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
            }],
        }),
    )
    .await;
    assert_eq!(status, 201, "{body:?}");
}

/// Persisted upstream references are read once for the whole batch; the errors
/// still follow the proxies' payload order, one per proxy.
#[tokio::test]
async fn batch_reports_upstream_reference_errors_per_proxy_in_payload_order() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let namespace = "bulk-references";
    for (namespace, id) in [
        (namespace, "stored-upstream"),
        ("bulk-references-other", "foreign-upstream"),
    ] {
        let (status, body) = post_ns(&base, "/upstreams", namespace, &named_upstream(id, id)).await;
        assert_eq!(status, 201, "{body:?}");
    }
    let mut proxies = plain_proxies(5, "refs");
    for (proxy, upstream_id) in proxies.iter_mut().zip([
        "stored-upstream",
        "z-missing-upstream",
        "stored-upstream",
        "foreign-upstream",
        "z-missing-upstream",
    ]) {
        proxy["upstream_id"] = json!(upstream_id);
    }
    proxies[2]["upstream_subset"] = json!("missing-subset");

    let (status, body) = post_ns(&base, "/batch", namespace, &json!({"proxies": &proxies})).await;
    assert_eq!(status, 400, "{body:?}");
    let text = body.to_string();
    let positions: Vec<usize> = [
        "Proxy 'refs-proxy-0001' references upstream_id 'z-missing-upstream' that does not exist",
        "Proxy 'refs-proxy-0002' references upstream_subset 'missing-subset' that is not defined on upstream_id 'stored-upstream'",
        "Proxy 'refs-proxy-0003' references upstream_id 'foreign-upstream' that does not exist",
        "Proxy 'refs-proxy-0004' references upstream_id 'z-missing-upstream' that does not exist",
    ]
    .iter()
    .map(|message| {
        text.find(message)
            .unwrap_or_else(|| panic!("missing {message:?} in {text}"))
    })
    .collect();
    assert!(positions.is_sorted(), "errors out of order: {text}");
    assert!(!text.contains("refs-proxy-0000"), "{text}");
}

/// Every bulk read finds a value its point check would reject, in the requested
/// namespace only, whichever read batch the value falls in.
#[tokio::test]
async fn bulk_uniqueness_reads_agree_with_the_point_checks() {
    let tmp = TempDir::new().unwrap();
    let store = make_store(&tmp).await;
    let (base, _shutdown) = start_admin(admin_state(store.clone())).await;
    let namespace = "bulk-prefilter";
    let key = "prefilter-key-0123456789abcdef012345";
    for (path, seed) in [
        (
            "/consumers",
            json!({
                "id": "held-id",
                "username": "held-user",
                "custom_id": "held-custom",
                "credentials": {
                    "keyauth": [{"key": key}],
                    "mtls_auth": [{"identity": "held.example.test"}],
                },
            }),
        ),
        ("/upstreams", named_upstream("held-upstream", "held-name")),
        (
            "/proxies",
            json!({
                "id": "held-path",
                "name": "held-name",
                "listen_path": "/held",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
            }),
        ),
        (
            "/proxies",
            json!({
                "id": "held-host-only",
                "hosts": ["held.test"],
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080,
            }),
        ),
    ] {
        let (status, body) = post_ns(&base, path, namespace, &seed).await;
        assert_eq!(status, 201, "seed {path} failed: {body:?}");
    }

    let free: Vec<String> = (0..501).map(|index| format!("free-{index:04}")).collect();
    for (kind, held) in [
        (UniqueValue::ConsumerIdentity, "held-id"),
        (UniqueValue::ConsumerIdentity, "held-user"),
        (UniqueValue::ConsumerIdentity, "held-custom"),
        (UniqueValue::KeyauthKey, key),
        (UniqueValue::MtlsIdentity, "held.example.test"),
        // The mTLS index stores the trimmed identity, and so does the point
        // check.
        (UniqueValue::MtlsIdentity, " held.example.test "),
        (UniqueValue::ProxyName, "held-name"),
        (UniqueValue::UpstreamName, "held-name"),
    ] {
        let mut values = free.clone();
        assert!(
            !store
                .any_value_stored(namespace, kind, &values)
                .await
                .unwrap(),
            "{kind:?}"
        );
        values.push(held.to_string());
        for (queried, expected) in [(namespace, true), ("bulk-prefilter-other", false)] {
            assert_eq!(
                store
                    .any_value_stored(queried, kind, &values)
                    .await
                    .unwrap(),
                expected,
                "{kind:?} {held:?} in {queried}"
            );
        }
    }

    let mut keys: Vec<_> = free
        .iter()
        .map(|path| (None, Some(format!("/{path}"))))
        .collect();
    keys.extend([
        (Some(8443), Some("/held".to_string())),
        (Some(8443), None),
        (Some(9443), None),
    ]);
    assert!(
        store
            .stored_route_keys(namespace, &keys)
            .await
            .unwrap()
            .is_empty(),
        "the stored routes have no port"
    );
    let held = [(None, Some("/held".to_string())), (None, None)];
    keys.extend(held.clone());
    assert_eq!(
        store.stored_route_keys(namespace, &keys).await.unwrap(),
        held.into_iter().collect::<std::collections::HashSet<_>>()
    );
    assert!(
        store
            .stored_route_keys("bulk-prefilter-other", &keys)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A bulk read that fails must not hide the conflict of an earlier item. With
/// no conflict before it, the failure is still a retryable 503.
#[tokio::test]
async fn batch_reports_a_conflict_before_a_later_failed_read() {
    let tmp = TempDir::new().unwrap();
    let store = make_store(&tmp).await;
    let (base, _shutdown) = start_admin(admin_state(store.clone())).await;
    let namespace = "bulk-read-failure";
    let seed = json!({"id": "seed", "username": "seed-user"});
    let (status, body) = post_ns(&base, "/consumers", namespace, &seed).await;
    assert_eq!(status, 201, "{body:?}");
    sqlx::query("DROP TABLE consumer_credential_index")
        .execute(&store.pool())
        .await
        .unwrap();

    let conflicting = json!({"id": "first", "username": "seed-user"});
    let with_key = json!({
        "id": "second",
        "username": "second-user",
        "credentials": {"keyauth": [{"key": "failure-key-0123456789abcdef0123456"}]},
    });
    let message = conflict_message(
        &base,
        "/batch",
        namespace,
        &json!({"consumers": [&conflicting, &with_key]}),
    )
    .await;
    assert!(message.contains("seed-user"), "{message}");
    let (status, body) = post_ns(
        &base,
        "/batch",
        namespace,
        &json!({"consumers": [&with_key, &conflicting]}),
    )
    .await;
    assert_eq!(status, 503, "{body:?}");
}

/// Persisted upstreams are read a few at a time; a reference in any read must
/// resolve, with its subsets.
#[tokio::test]
async fn batch_resolves_upstream_references_across_bounded_reads() {
    const COUNT: usize = 45;
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let namespace = "bounded-references";
    let upstreams: Vec<Value> = (0..COUNT)
        .map(|index| {
            let mut upstream =
                named_upstream(&format!("up-{index:02}"), &format!("up-name-{index:02}"));
            upstream["targets"][0]["tags"] = json!({"version": "v1"});
            upstream["subsets"] = json!([{"name": "v1", "labels": {"version": "v1"}}]);
            upstream
        })
        .collect();
    let (status, body) =
        post_ns(&base, "/batch", namespace, &json!({"upstreams": upstreams})).await;
    assert_eq!(status, 201, "{body:?}");

    let mut proxies = plain_proxies(COUNT, "bounded");
    for (index, proxy) in proxies.iter_mut().enumerate() {
        proxy["upstream_id"] = json!(format!("up-{index:02}"));
        proxy["upstream_subset"] = json!("v1");
    }
    proxies[30]["upstream_id"] = json!("up-missing");
    proxies[44]["upstream_subset"] = json!("v2");
    let (status, body) = post_ns(&base, "/batch", namespace, &json!({"proxies": &proxies})).await;
    assert_eq!(status, 400, "{body:?}");
    let text = body.to_string();
    assert_eq!(text.matches("that does not exist").count(), 1, "{text}");
    assert!(text.contains("upstream_subset 'v2'"), "{text}");
    for index in (0..COUNT).filter(|index| ![30, 44].contains(index)) {
        let id = format!("bounded-proxy-{index:04}");
        assert!(!text.contains(&id), "{id}: {text}");
    }

    proxies[30]["upstream_id"] = json!("up-30");
    proxies[44]["upstream_subset"] = json!("v1");
    let (status, body) = post_ns(&base, "/batch", namespace, &json!({"proxies": &proxies})).await;
    assert_eq!(status, 201, "{body:?}");
}

async fn count_rows(store: &DatabaseStore, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&store.pool())
        .await
        .unwrap_or_else(|error| panic!("{sql}: {error}"))
}

fn stored_consumer(namespace: &str, id: &str, username: &str) -> Consumer {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "username": username,
    }))
    .expect("consumer fixture")
}

/// Record every raise of the per-namespace change counter, which each group of
/// inserted rows does once.
async fn record_change_counter_updates(store: &DatabaseStore) {
    for sql in [
        "CREATE TABLE counter_updates (added INTEGER NOT NULL)",
        "CREATE TRIGGER record_counter_updates \
         AFTER UPDATE OF changes_since_compaction ON config_change_locks \
         WHEN NEW.changes_since_compaction > OLD.changes_since_compaction \
         BEGIN INSERT INTO counter_updates VALUES \
         (NEW.changes_since_compaction - OLD.changes_since_compaction); END",
    ] {
        sqlx::query(sql)
            .execute(&store.pool())
            .await
            .expect("record counter updates");
    }
}

/// Consumers are written with multi-row statements (issue #8263). A graph that
/// spans both a persistence chunk and many statements must leave the rows,
/// index entries, change log and change counter a row-by-row write left.
#[tokio::test]
async fn multi_row_consumer_batch_writes_every_row_index_and_change_in_order() {
    const COUNT: usize = 1_200;
    let tmp = TempDir::new().unwrap();
    let store = make_store(&tmp).await;
    record_change_counter_updates(&store).await;
    let (base, _shutdown) = start_admin(admin_state(store.clone())).await;
    let namespace = "multi-row";
    // Descending ids, so the change log order cannot come from sorted keys.
    let consumers: Vec<Value> = (0..COUNT)
        .rev()
        .map(|index| {
            let mut consumer = json!({
                "id": format!("consumer-{index:04}"),
                "username": format!("user-{index:04}"),
            });
            if index % 3 == 0 {
                // One value in two fields is one identity.
                consumer["custom_id"] = json!(format!("user-{index:04}"));
            } else if index % 3 == 1 {
                consumer["custom_id"] = json!(format!("custom-{index:04}"));
                consumer["credentials"] = json!({
                    "keyauth": [
                        {"key": format!("first-key-0123456789abcdef-{index:04}")},
                        {"key": format!("second-key-0123456789abcdef-{index:04}")},
                    ],
                });
            }
            consumer
        })
        .collect();
    let (status, body) = post_ns(
        &base,
        "/batch",
        namespace,
        &json!({"consumers": &consumers}),
    )
    .await;
    assert_eq!(status, 201, "{body:?}");
    assert_eq!(body["created"]["consumers"], COUNT);

    let with_custom_id = (COUNT / 3) as i64;
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM consumers").await,
        COUNT as i64
    );
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM consumer_identity_index").await,
        2 * COUNT as i64 + with_custom_id
    );
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM consumer_credential_index").await,
        2 * with_custom_id
    );
    for index in [0, 1, 99, 100, 101, 999, 1_000, 1_199] {
        let expected = &consumers[index];
        let stored = store
            .get_consumer(namespace, expected["id"].as_str().unwrap())
            .await
            .unwrap()
            .expect("stored consumer");
        assert_eq!(stored.username, expected["username"].as_str().unwrap());
        assert_eq!(stored.custom_id.as_deref(), expected["custom_id"].as_str());
        assert_eq!(
            stored.credential_entries("keyauth").len(),
            expected["credentials"]["keyauth"]
                .as_array()
                .map_or(0, Vec::len)
        );
    }

    let changes: Vec<String> = sqlx::query_scalar(
        "SELECT resource_id FROM config_changes \
         WHERE namespace = 'multi-row' AND resource_type = 'consumer' AND operation = 'upsert' \
         ORDER BY sequence",
    )
    .fetch_all(&store.pool())
    .await
    .unwrap();
    let expected: Vec<&str> = consumers
        .iter()
        .map(|consumer| consumer["id"].as_str().unwrap())
        .collect();
    assert_eq!(changes, expected, "one change row per consumer, in order");

    // The counter still rises by one per change, in far fewer statements.
    assert_eq!(
        count_rows(&store, "SELECT SUM(added) FROM counter_updates").await,
        COUNT as i64
    );
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM counter_updates").await,
        12,
        "1,200 consumers take twelve groups of 100"
    );
}

/// A collision between consumers of different statements still fails on the
/// identity index and leaves nothing behind; the same values in different
/// namespaces do not collide, and each namespace counts its own changes.
#[tokio::test]
async fn multi_row_consumer_batch_keeps_collisions_and_namespaces_apart() {
    let tmp = TempDir::new().unwrap();
    let store = make_store(&tmp).await;
    let mode = BatchConfigWriteMode::Admission;

    for (first, second) in [(3, 7), (3, 950), (949, 950)] {
        let mut consumers: Vec<Consumer> = (0..1_000)
            .map(|index| {
                stored_consumer(
                    "collide",
                    &format!("c-{index:04}"),
                    &format!("u-{index:04}"),
                )
            })
            .collect();
        // A cross-field collision: only the identity index can see it.
        consumers[second].custom_id = Some(consumers[first].id.clone());
        let error = store
            .batch_create_consumers(&consumers, &mode)
            .await
            .expect_err("cross-field identity collision");
        assert!(
            format!("{error:#}").contains("consumer_identity_index"),
            "{first}/{second}: {error:#}"
        );
        for sql in [
            "SELECT COUNT(*) FROM consumers",
            "SELECT COUNT(*) FROM consumer_identity_index",
            "SELECT COUNT(*) FROM config_changes",
        ] {
            assert_eq!(count_rows(&store, sql).await, 0, "{first}/{second}: {sql}");
        }
    }

    record_change_counter_updates(&store).await;
    // Interleaved namespaces that reuse every id and username.
    let consumers: Vec<Consumer> = (0..300)
        .map(|index| {
            let namespace = if index % 3 == 0 { "ns-a" } else { "ns-b" };
            let id = if index % 3 == 0 { index } else { index + 1_000 };
            let shared = if index % 3 == 1 { index - 1 } else { id };
            stored_consumer(
                namespace,
                &format!("c-{shared:04}"),
                &format!("u-{shared:04}"),
            )
        })
        .collect();
    assert_eq!(
        store
            .batch_create_consumers(&consumers, &mode)
            .await
            .expect("ids are unique per namespace only"),
        300
    );
    for (sql, expected) in [
        (
            "SELECT changes_since_compaction FROM config_change_locks WHERE lock_name = 'ns-a'",
            100,
        ),
        (
            "SELECT changes_since_compaction FROM config_change_locks WHERE lock_name = 'ns-b'",
            200,
        ),
        (
            "SELECT COUNT(*) FROM config_changes WHERE namespace = 'ns-a'",
            100,
        ),
        (
            "SELECT COUNT(*) FROM config_changes WHERE namespace = 'ns-b'",
            200,
        ),
        ("SELECT COUNT(*) FROM counter_updates", 6),
    ] {
        assert_eq!(count_rows(&store, sql).await, expected, "{sql}");
    }

    // Rows too large to share one statement are written one at a time.
    let large: Vec<Consumer> = (0..3)
        .map(|index| {
            let mut consumer =
                stored_consumer("ns-large", &format!("l-{index}"), &format!("lu-{index}"));
            consumer.acl_groups = vec!["g".repeat(700 * 1024)];
            consumer
        })
        .collect();
    store
        .batch_create_consumers(&large, &mode)
        .await
        .expect("large consumers");
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM counter_updates").await,
        9
    );
    // Every bound value counts: 60 rows of about 10 KiB take groups of 25.
    let medium: Vec<Consumer> = (0..60)
        .map(|index| {
            let username = format!("mu-{index:02}-{}", "x".repeat(10 * 1024));
            stored_consumer("ns-medium", &format!("m-{index:02}"), &username)
        })
        .collect();
    store
        .batch_create_consumers(&medium, &mode)
        .await
        .expect("medium consumers");
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM counter_updates").await,
        12
    );
    for consumer in &large {
        let stored = store
            .get_consumer("ns-large", &consumer.id)
            .await
            .unwrap()
            .expect("large consumer");
        assert_eq!(stored.acl_groups, consumer.acl_groups);
    }
}

async fn change_ids(
    store: &DatabaseStore,
    namespace: &str,
    resource_type: &str,
    operation: &str,
) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT resource_id FROM config_changes \
         WHERE namespace = ? AND resource_type = ? AND operation = ? ORDER BY sequence",
    )
    .bind(namespace)
    .bind(resource_type)
    .bind(operation)
    .fetch_all(&store.pool())
    .await
    .expect("change rows")
}

/// A batch, a namespace rename and a namespace clear each log one change per
/// resource and kind, but write them in one group per kind instead of one
/// statement pair per resource.
#[tokio::test]
async fn bulk_writes_group_their_change_log_rows() {
    // More than the 180 rows one change-log statement holds.
    const COUNT: usize = 200;
    const KINDS: [&str; 4] = ["proxy", "plugin_config", "consumer", "upstream"];
    let tmp = TempDir::new().unwrap();
    let store = make_store(&tmp).await;
    record_change_counter_updates(&store).await;
    let (base, _shutdown) = start_admin(admin_state(store.clone())).await;

    let mut graph = graph_payload(COUNT, "log");
    // Proxy 0 gains two plugins and proxy 1 none: one change for proxy 0.
    graph["plugin_configs"][1]["proxy_id"] = json!("log-proxy-0");
    graph["plugin_configs"][1]["enabled"] = json!(false);
    graph["proxies"][0]["plugins"] = json!([
        {"plugin_config_id": "log-plugin-0"},
        {"plugin_config_id": "log-plugin-1"},
    ]);
    graph["proxies"][1]["plugins"] = json!([]);
    let (status, body) = post_ns(&base, "/batch", "log-old", &graph).await;
    assert_eq!(status, 201, "{body:?}");

    let ids = |kind: &str| -> Vec<String> {
        (0..COUNT)
            .map(|index| format!("log-{kind}-{index}"))
            .collect()
    };
    for (resource_type, kind) in [
        ("upstream", "upstream"),
        ("plugin_config", "plugin"),
        ("consumer", "consumer"),
    ] {
        assert_eq!(
            change_ids(&store, "log-old", resource_type, "upsert").await,
            ids(kind),
            "{resource_type}"
        );
    }
    let mut proxies = ids("proxy");
    proxies.extend(ids("proxy").into_iter().filter(|id| id != "log-proxy-1"));
    assert_eq!(
        change_ids(&store, "log-old", "proxy", "upsert").await,
        proxies,
        "one change when created, one when plugins are attached"
    );
    assert_eq!(
        count_rows(&store, "SELECT SUM(added) FROM counter_updates").await,
        (5 * COUNT - 1) as i64
    );
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM counter_updates").await,
        6,
        "two groups of consumers, then one group per kind and one for attached proxies"
    );

    let renamed = reqwest::Client::new()
        .put(format!("{base}/namespaces/log-old"))
        .bearer_auth(admin_token())
        .json(&json!({"name": "log-new"}))
        .send()
        .await
        .expect("rename request");
    assert_eq!(renamed.status().as_u16(), 200);
    store
        .delete_all_resources("log-new", &BatchConfigWriteMode::Admission)
        .await
        .expect("clear namespace");

    for resource_type in KINDS {
        let kind = resource_type.trim_end_matches("_config");
        let mut expected = ids(kind);
        expected.sort();
        for (namespace, operation) in [
            ("log-old", "delete"),
            ("log-new", "upsert"),
            ("log-new", "delete"),
        ] {
            let mut logged = change_ids(&store, namespace, resource_type, operation).await;
            logged.sort();
            assert_eq!(logged, expected, "{namespace} {resource_type} {operation}");
        }
    }
    assert_eq!(
        count_rows(&store, "SELECT SUM(added) FROM counter_updates").await,
        (5 * COUNT - 1 + 12 * COUNT) as i64
    );
    assert_eq!(
        count_rows(&store, "SELECT COUNT(*) FROM counter_updates").await,
        6 + 12,
        "one group per kind for the tombstones, the moved rows and the clear"
    );
}
