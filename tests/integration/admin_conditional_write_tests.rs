//! `ETag` / `If-Match` conditional writes on full-replacement admin resources.
//!
//! Two administrators editing the same proxy each hold the representation they
//! opened. A full-replacement `PUT` from the second, unconditioned, reverts the
//! first administrator's accepted change. These tests drive the real admin
//! listener over SQLite and pin the contract that closes that gap:
//!
//! * `GET` issues a strong `ETag`; a `PUT`/`DELETE` whose `If-Match` no longer
//!   matches is refused with `412` and changes nothing;
//! * the comparison and the write are atomic — of two concurrent writes that
//!   hold the same tag, exactly one commits;
//! * a malformed header, a weak tag, or `If-Match` on a route that does not
//!   evaluate it is never treated as "no precondition".

use crate::scaffolding::port_registry::TestSocket;

use arc_swap::ArcSwap;
use ferrum_edge::admin::{
    AdminState, AdminWriteApply,
    jwt_auth::{JwtConfig, JwtManager},
    serve_admin_on_listener,
};
use ferrum_edge::config::config_change_watch::ConfigChangeWakeSignal;
use ferrum_edge::config::db_backend::{
    BatchConfigWriteMode, DatabaseBackend, NamespaceConfigAdmissionLeaseBackend,
};
use ferrum_edge::config::db_loader::{DatabaseStore, DbPoolConfig};
use ferrum_edge::grpc::cp_server::CpScope;
use ferrum_edge::time_compat::UtcTimestamp;
use jsonwebtoken::{EncodingKey, Header, encode};
use reqwest::Method;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tempfile::TempDir;

const JWT_SECRET: &str = "test-secret-key-for-conditional-writes-32";
const JWT_ISSUER: &str = "test-ferrum-edge";

fn jwt_manager_with_secret(secret: &str) -> JwtManager {
    JwtManager::new(JwtConfig {
        secret: secret.to_string(),
        issuer: JWT_ISSUER.to_string(),
        audience: None,
        max_ttl_seconds: 3600,
        algorithm: jsonwebtoken::Algorithm::HS256,
    })
}

fn token_with_role(secret: &str, role: &str) -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": JWT_ISSUER,
        "sub": "conditional-writer",
        "role": role,
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .expect("token encodes")
}

fn admin_token() -> String {
    token_with_role(JWT_SECRET, "admin")
}

async fn make_store(dir: &TempDir) -> Arc<DatabaseStore> {
    make_store_with_url(dir).await.0
}

async fn make_store_with_url(dir: &TempDir) -> (Arc<DatabaseStore>, String) {
    let db_path = dir
        .path()
        .join(format!("conditional-{}.db", uuid::Uuid::new_v4()));
    let url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let store = DatabaseStore::connect_with_pool_config(
        "sqlite",
        &url,
        DbPoolConfig {
            max_connections: 4,
            min_connections: 0,
            acquire_timeout_seconds: 10,
            idle_timeout_seconds: 60,
            max_lifetime_seconds: 300,
            connect_timeout_seconds: 5,
            statement_timeout_seconds: 0,
        },
    )
    .await
    .expect("connect sqlite store");
    (Arc::new(store), url)
}

fn admin_state(db: Arc<dyn DatabaseBackend>, secret: &str) -> AdminState {
    AdminState {
        db: Some(db),
        jwt_manager: jwt_manager_with_secret(secret),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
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
        external_ref_policy: Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    }
}

async fn start_admin(state: AdminState) -> (String, tokio::sync::watch::Sender<bool>) {
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr parses");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener = tokio::net::TcpListener::bind_test(addr)
        .await
        .expect("bind");
    let actual = listener.local_addr().expect("local addr");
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
            return (format!("http://{actual}"), shutdown_tx);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("admin listener at {actual} never became ready");
}

struct Reply {
    status: u16,
    etag: Option<String>,
    body: Value,
}

async fn send(
    method: Method,
    base: &str,
    path: &str,
    token: &str,
    if_match: Option<&str>,
    body: Option<&Value>,
) -> Reply {
    send_ns(method, base, path, token, if_match, body, "ferrum").await
}

async fn send_ns(
    method: Method,
    base: &str,
    path: &str,
    token: &str,
    if_match: Option<&str>,
    body: Option<&Value>,
    namespace: &str,
) -> Reply {
    let mut request = reqwest::Client::new()
        .request(method, format!("{base}{path}"))
        .bearer_auth(token)
        .header("X-Ferrum-Namespace", namespace);
    if let Some(if_match) = if_match {
        request = request.header("If-Match", if_match);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.expect("request succeeds");
    let status = response.status().as_u16();
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().expect("etag is ascii").to_string());
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    Reply { status, etag, body }
}

async fn get_ns(base: &str, path: &str, namespace: &str) -> Reply {
    send_ns(
        Method::GET,
        base,
        path,
        &admin_token(),
        None,
        None,
        namespace,
    )
    .await
}

async fn get(base: &str, path: &str) -> Reply {
    send(Method::GET, base, path, &admin_token(), None, None).await
}

/// Handler-owned admission guards release their database lease from an async
/// cleanup task after the response returns, so wait briefly before competing.
async fn acquire_namespace_config_admission_lease_after_handler(
    db: &dyn DatabaseBackend,
    namespace: &str,
    owner: &str,
) -> u64 {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(generation) = db
                .try_acquire_namespace_config_admission_lease(namespace, owner)
                .await
                .expect("lease acquisition succeeds after handler response")
            {
                return generation;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("handler's admission lease is released within five seconds")
}

async fn create(base: &str, collection: &str, body: Value) {
    let reply = send(
        Method::POST,
        base,
        collection,
        &admin_token(),
        None,
        Some(&body),
    )
    .await;
    assert_eq!(reply.status, 201, "seed {collection}: {}", reply.body);
}

fn proxy(backend_host: &str, read_timeout_ms: u64) -> Value {
    json!({
        "id": "shared-proxy",
        "listen_path": "/shared",
        "backend_scheme": "http",
        "backend_host": backend_host,
        "backend_port": 8080,
        "backend_read_timeout_ms": read_timeout_ms,
    })
}

async fn serve() -> (TempDir, String, tokio::sync::watch::Sender<bool>) {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (base, shutdown) = start_admin(admin_state(db, JWT_SECRET)).await;
    (dir, base, shutdown)
}

/// The two-administrator sequence from the Foundry report: both open the
/// editor, the first changes the backend and saves, the second changes only a
/// timeout and submits the draft it opened. The second save must not revert
/// the backend.
#[tokio::test]
async fn stale_full_replacement_put_is_refused_and_newer_change_survives() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend-a.internal", 30_000)).await;

    let opened_by_first = get(&base, "/proxies/shared-proxy").await;
    let opened_by_second = get(&base, "/proxies/shared-proxy").await;
    let first_tag = opened_by_first.etag.expect("GET issues an ETag");
    let second_tag = opened_by_second.etag.expect("GET issues an ETag");
    assert_eq!(
        first_tag, second_tag,
        "two reads of one representation must carry one tag"
    );
    assert!(
        first_tag.starts_with('"') && first_tag.ends_with('"') && !first_tag.starts_with("W/"),
        "the tag is a quoted strong entity-tag: {first_tag}"
    );

    let first_save = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        Some(&first_tag),
        Some(&proxy("backend-b.internal", 30_000)),
    )
    .await;
    assert_eq!(first_save.status, 200, "first save: {}", first_save.body);

    let second_save = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        Some(&second_tag),
        Some(&proxy("backend-a.internal", 45_000)),
    )
    .await;
    assert_eq!(
        second_save.status, 412,
        "a save from a stale draft must be refused: {}",
        second_save.body
    );
    let message = second_save.body["error"].as_str().unwrap_or_default();
    assert!(
        message.contains("shared-proxy") && message.contains("re-read"),
        "the refusal names the resource and the recovery: {message}"
    );

    let current = get(&base, "/proxies/shared-proxy").await;
    assert_eq!(current.body["backend_host"], "backend-b.internal");
    assert_eq!(current.body["backend_read_timeout_ms"], 30_000);
    assert_ne!(
        current.etag.as_deref(),
        Some(second_tag.as_str()),
        "the accepted change must advance the tag"
    );

    // Re-read, reapply, and save against the current tag: accepted.
    let reapplied = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        current.etag.as_deref(),
        Some(&proxy("backend-b.internal", 45_000)),
    )
    .await;
    assert_eq!(reapplied.status, 200, "reapplied save: {}", reapplied.body);
    let settled = get(&base, "/proxies/shared-proxy").await;
    assert_eq!(settled.body["backend_host"], "backend-b.internal");
    assert_eq!(settled.body["backend_read_timeout_ms"], 45_000);
}

/// The comparison and the write happen under the namespace admission lease, so
/// two writers racing on the same tag cannot both commit.
#[tokio::test]
async fn concurrent_writes_holding_one_tag_commit_exactly_once() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend-a.internal", 30_000)).await;
    let tag = get(&base, "/proxies/shared-proxy")
        .await
        .etag
        .expect("GET issues an ETag");

    let writers = (0..6).map(|index| {
        let base = base.clone();
        let tag = tag.clone();
        tokio::spawn(async move {
            let body = proxy(&format!("backend-{index}.internal"), 30_000);
            let reply = send(
                Method::PUT,
                &base,
                "/proxies/shared-proxy",
                &admin_token(),
                Some(&tag),
                Some(&body),
            )
            .await;
            (index, reply.status)
        })
    });
    let mut accepted = Vec::new();
    for writer in writers {
        let (index, status) = writer.await.expect("writer task");
        match status {
            200 => accepted.push(index),
            412 => {}
            other => panic!("writer {index} got unexpected status {other}"),
        }
    }
    assert_eq!(
        accepted.len(),
        1,
        "exactly one writer commits: {accepted:?}"
    );
    let current = get(&base, "/proxies/shared-proxy").await;
    assert_eq!(
        current.body["backend_host"],
        format!("backend-{}.internal", accepted[0]),
        "the stored proxy is the one accepted write"
    );
}

#[tokio::test]
async fn unconditional_writes_are_unchanged_and_star_requires_existence() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend-a.internal", 30_000)).await;

    let unconditional = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        None,
        Some(&proxy("backend-b.internal", 30_000)),
    )
    .await;
    assert_eq!(unconditional.status, 200, "{}", unconditional.body);

    let star = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        Some("*"),
        Some(&proxy("backend-c.internal", 30_000)),
    )
    .await;
    assert_eq!(star.status, 200, "{}", star.body);

    // A precondition is ignored when the unconditional request would 404.
    let missing = send(
        Method::PUT,
        &base,
        "/proxies/never-created",
        &admin_token(),
        Some("*"),
        Some(&proxy("backend-c.internal", 30_000)),
    )
    .await;
    assert_eq!(missing.status, 404, "{}", missing.body);
}

#[tokio::test]
async fn weak_malformed_and_list_tags_are_evaluated_strictly() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend-a.internal", 30_000)).await;
    let tag = get(&base, "/proxies/shared-proxy")
        .await
        .etag
        .expect("GET issues an ETag");
    let path = "/proxies/shared-proxy";
    let body = proxy("backend-b.internal", 30_000);

    // If-Match uses strong comparison: the weak form of the current tag fails.
    let weak = format!("W/{tag}");
    let reply = send(
        Method::PUT,
        &base,
        path,
        &admin_token(),
        Some(&weak),
        Some(&body),
    )
    .await;
    assert_eq!(reply.status, 412, "weak tag: {}", reply.body);

    for malformed in [
        "",
        "unquoted",
        "\"unterminated",
        "\"a\" \"b\"",
        "*, \"a\"",
        // A wildcard is the whole header or nothing: repeated, or beside a
        // list separator, it is malformed, never an existence-only write.
        "*, *",
        "* *",
        "*,",
        ",*",
        ", *",
        "*, ",
    ] {
        let reply = send(
            Method::PUT,
            &base,
            path,
            &admin_token(),
            Some(malformed),
            Some(&body),
        )
        .await;
        assert_eq!(
            reply.status, 400,
            "malformed If-Match {malformed:?} must not be treated as absent: {}",
            reply.body
        );
    }

    // A list matches when any member matches.
    let list = format!("\"stale\", {tag}");
    let reply = send(
        Method::PUT,
        &base,
        path,
        &admin_token(),
        Some(&list),
        Some(&body),
    )
    .await;
    assert_eq!(reply.status, 200, "list containing the tag: {}", reply.body);

    let current = get(&base, path).await;
    assert_eq!(current.body["backend_host"], "backend-b.internal");
}

#[tokio::test]
async fn a_malformed_header_never_preempts_the_role_gate() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend-a.internal", 30_000)).await;
    let viewer = token_with_role(JWT_SECRET, "viewer");
    let reply = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &viewer,
        Some("unquoted"),
        Some(&proxy("backend-b.internal", 30_000)),
    )
    .await;
    assert_eq!(reply.status, 403, "{}", reply.body);
}

#[tokio::test]
async fn stale_delete_is_refused_and_current_delete_succeeds() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend-a.internal", 30_000)).await;
    let stale = get(&base, "/proxies/shared-proxy")
        .await
        .etag
        .expect("GET issues an ETag");
    let update = send(
        Method::PUT,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        None,
        Some(&proxy("backend-b.internal", 30_000)),
    )
    .await;
    assert_eq!(update.status, 200, "{}", update.body);

    let refused = send(
        Method::DELETE,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        Some(&stale),
        None,
    )
    .await;
    assert_eq!(refused.status, 412, "stale delete: {}", refused.body);
    assert_eq!(get(&base, "/proxies/shared-proxy").await.status, 200);

    let current = get(&base, "/proxies/shared-proxy")
        .await
        .etag
        .expect("GET issues an ETag");
    let deleted = send(
        Method::DELETE,
        &base,
        "/proxies/shared-proxy",
        &admin_token(),
        Some(&current),
        None,
    )
    .await;
    assert_eq!(deleted.status, 204, "current delete: {}", deleted.body);
    assert_eq!(get(&base, "/proxies/shared-proxy").await.status, 404);
}

/// Upstreams, consumers, and plugin configs share the contract.
#[tokio::test]
async fn every_full_replacement_family_refuses_a_stale_tag() {
    let (_dir, base, _shutdown) = serve().await;
    let cases = [
        (
            "/upstreams",
            "/upstreams/shared-upstream",
            json!({"id": "shared-upstream", "name": "shared", "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]}),
            json!({"id": "shared-upstream", "name": "shared", "targets": [{"host": "10.0.0.2", "port": 8080, "weight": 100}]}),
            json!({"id": "shared-upstream", "name": "renamed", "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]}),
        ),
        (
            "/consumers",
            "/consumers/shared-consumer",
            json!({"id": "shared-consumer", "username": "alice"}),
            json!({"id": "shared-consumer", "username": "alice", "custom_id": "first"}),
            json!({"id": "shared-consumer", "username": "alice", "custom_id": "second"}),
        ),
        (
            "/plugins/config",
            "/plugins/config/shared-plugin?expected_proxy_ids=",
            json!({"id": "shared-plugin", "plugin_name": "cors", "scope": "global", "enabled": false, "config": {"allowed_origins": ["https://a.example"]}}),
            json!({"id": "shared-plugin", "plugin_name": "cors", "scope": "global", "enabled": true, "config": {"allowed_origins": ["https://a.example"]}}),
            json!({"id": "shared-plugin", "plugin_name": "cors", "scope": "global", "enabled": false, "config": {"allowed_origins": ["https://b.example"]}}),
        ),
    ];
    for (collection, path, seed, first, second) in cases {
        create(&base, collection, seed).await;
        let tag = get(&base, path).await.etag.expect("GET issues an ETag");
        let accepted = send(
            Method::PUT,
            &base,
            path,
            &admin_token(),
            Some(&tag),
            Some(&first),
        )
        .await;
        assert_eq!(accepted.status, 200, "{path} first: {}", accepted.body);
        let refused = send(
            Method::PUT,
            &base,
            path,
            &admin_token(),
            Some(&tag),
            Some(&second),
        )
        .await;
        assert_eq!(refused.status, 412, "{path} stale: {}", refused.body);
    }
    let upstream = get(&base, "/upstreams/shared-upstream").await;
    assert_eq!(upstream.body["targets"][0]["host"], "10.0.0.2");
    let consumer = get(&base, "/consumers/shared-consumer").await;
    assert_eq!(consumer.body["custom_id"], "first");
    let plugin = get(&base, "/plugins/config/shared-plugin").await;
    assert_eq!(plugin.body["enabled"], true);
}

/// A tag is bound to the resource it was issued for: identical bodies under
/// different ids never share one.
#[tokio::test]
async fn a_tag_never_satisfies_a_precondition_on_another_resource() {
    let (_dir, base, _shutdown) = serve().await;
    for id in ["consumer-one", "consumer-two"] {
        create(&base, "/consumers", json!({"id": id, "username": id})).await;
    }
    let one = get(&base, "/consumers/consumer-one")
        .await
        .etag
        .expect("tag");
    let reply = send(
        Method::PUT,
        &base,
        "/consumers/consumer-two",
        &admin_token(),
        Some(&one),
        Some(&json!({"id": "consumer-two", "username": "consumer-two"})),
    )
    .await;
    assert_eq!(reply.status, 412, "{}", reply.body);
}

/// Replicas that accept the same admin tokens agree on tags; a different
/// secret yields a different tag, so a tag is not a plain digest of the body.
#[tokio::test]
async fn tags_are_keyed_by_the_admin_secret_and_shared_by_replicas() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (replica_a, _a) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let (replica_b, _b) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let other_secret = "a-different-admin-secret-of-32-chars!";
    let (other, _c) = start_admin(admin_state(db, other_secret)).await;

    create(&replica_a, "/proxies", proxy("backend-a.internal", 30_000)).await;
    let from_a = get(&replica_a, "/proxies/shared-proxy").await.etag;
    let from_b = get(&replica_b, "/proxies/shared-proxy").await.etag;
    let from_other = send(
        Method::GET,
        &other,
        "/proxies/shared-proxy",
        &token_with_role(other_secret, "admin"),
        None,
        None,
    )
    .await
    .etag;
    assert!(from_a.is_some());
    assert_eq!(from_a, from_b, "replicas sharing the secret share tags");
    assert_ne!(from_a, from_other, "the tag is keyed by the admin secret");

    // A tag read from one replica conditions a write on the other.
    let reply = send(
        Method::PUT,
        &replica_b,
        "/proxies/shared-proxy",
        &admin_token(),
        from_a.as_deref(),
        Some(&proxy("backend-b.internal", 30_000)),
    )
    .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
}

/// Routes that do not evaluate `If-Match` refuse it instead of writing
/// unconditionally — including trust bundles, which keep their own body
/// `revision` contract, and creates.
#[tokio::test]
async fn if_match_on_a_route_that_does_not_evaluate_it_is_refused() {
    let (_dir, base, _shutdown) = serve().await;
    let create_with_tag = send(
        Method::POST,
        &base,
        "/proxies",
        &admin_token(),
        Some("*"),
        Some(&proxy("backend-a.internal", 30_000)),
    )
    .await;
    assert_eq!(create_with_tag.status, 400, "{}", create_with_tag.body);
    assert_eq!(get(&base, "/proxies/shared-proxy").await.status, 404);

    let trust_bundle = send(
        Method::PUT,
        &base,
        "/gateway-trust-bundles/any",
        &admin_token(),
        Some("*"),
        Some(&json!({})),
    )
    .await;
    assert_eq!(trust_bundle.status, 400, "{}", trust_bundle.body);

    let batch = send(
        Method::POST,
        &base,
        "/batch",
        &admin_token(),
        Some("*"),
        Some(&json!({})),
    )
    .await;
    assert_eq!(batch.status, 400, "{}", batch.body);
}

fn if_match_spec_document(id: &str) -> Value {
    json!({
        "openapi": "3.0.3", "info": {"title": id, "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": id, "listen_path": format!("/{id}"),
            "backend_host": "backend.example.com", "backend_port": 8080}
    })
}

/// `POST /api-specs` and the cascading `DELETE /api-specs/{id}` dispatch before
/// the shared `If-Match` refusal, so they refuse the header themselves instead
/// of creating or deleting unconditionally, including when the header is the
/// strong `ETag` from `GET /api-specs/{id}` (issue #7439). The role gate still
/// answers first for a non-admin caller.
#[tokio::test]
async fn api_spec_create_and_delete_refuse_if_match_without_writing() {
    let (_dir, base, _shutdown) = serve().await;
    let imported = send(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&if_match_spec_document("spec-held")),
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let spec_id = imported.body["id"].as_str().unwrap().to_string();
    let spec_path = format!("/api-specs/{spec_id}");
    let read = get(&base, &spec_path).await;
    assert_eq!(read.status, 200, "{}", read.body);
    let spec_etag = read.etag.expect("GET /api-specs/{id} returns an ETag");

    let operator = token_with_role(JWT_SECRET, "operator");
    for header in [spec_etag.as_str(), "*", r#""row-token""#, "unquoted"] {
        let created = send(
            Method::POST,
            &base,
            "/api-specs",
            &admin_token(),
            Some(header),
            Some(&if_match_spec_document("spec-refused")),
        )
        .await;
        assert_eq!(
            created.status, 400,
            "POST If-Match {header}: {}",
            created.body
        );
        assert!(
            created.body["error"]
                .as_str()
                .is_some_and(|error| error.starts_with("If-Match is only supported")),
            "POST If-Match {header}: {}",
            created.body
        );

        let deleted = send(
            Method::DELETE,
            &base,
            &spec_path,
            &admin_token(),
            Some(header),
            None,
        )
        .await;
        assert_eq!(
            deleted.status, 400,
            "DELETE If-Match {header}: {}",
            deleted.body
        );
        assert!(
            deleted.body["error"]
                .as_str()
                .is_some_and(|error| error.starts_with("If-Match is only supported")),
            "DELETE If-Match {header}: {}",
            deleted.body
        );

        for (method, path, body) in [
            (
                Method::POST,
                "/api-specs",
                Some(if_match_spec_document("spec-operator")),
            ),
            (Method::DELETE, spec_path.as_str(), None),
        ] {
            let forbidden = send(
                method.clone(),
                &base,
                path,
                &operator,
                Some(header),
                body.as_ref(),
            )
            .await;
            assert_eq!(
                forbidden.status, 403,
                "{method} {path} as operator with If-Match {header}: {}",
                forbidden.body
            );
        }
    }

    // Nothing was created or deleted.
    let listed = get(&base, "/api-specs").await;
    assert_eq!(listed.status, 200, "{}", listed.body);
    let items = listed.body["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1, "{}", listed.body);
    assert_eq!(items[0]["id"], spec_id.as_str());
    assert_eq!(get(&base, &spec_path).await.status, 200);
    assert_eq!(get(&base, "/proxies/spec-held").await.status, 200);
    for refused in ["spec-refused", "spec-operator"] {
        assert_eq!(get(&base, &format!("/proxies/{refused}")).await.status, 404);
    }

    // Without the header the delete is still the documented unconditional
    // cascade.
    let deleted = send(
        Method::DELETE,
        &base,
        &spec_path,
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    assert_eq!(get(&base, &spec_path).await.status, 404);
    assert_eq!(get(&base, "/proxies/spec-held").await.status, 404);
}

// Fixture credential values for the credential sub-route tests (issue #7393).
const ENTRY_A: &str = "fixture-entry-a-0123456789abcdef";
const ENTRY_B: &str = "fixture-entry-b-0123456789abcdef";
const ENTRY_C: &str = "fixture-entry-c-0123456789abcdef";
const ENTRY_D: &str = "fixture-entry-d-0123456789abcdef";
const ROTATING_PATH: &str = "/consumers/rotating";

/// The stored `keyauth` entries, in order, read straight from the store:
/// every admin response redacts them.
async fn stored_entries(db: &dyn DatabaseBackend) -> Vec<String> {
    db.get_consumer("ferrum", "rotating")
        .await
        .expect("read consumer")
        .expect("consumer exists")
        .credential_entries("keyauth")
        .iter()
        .map(|entry| entry["key"].as_str().expect("string entry").to_string())
        .collect()
}

async fn seed_rotating_consumer(base: &str, entries: &[&str]) {
    let keyauth: Vec<Value> = entries.iter().map(|entry| json!({"key": entry})).collect();
    create(
        base,
        "/consumers",
        json!({"id": "rotating", "username": "rotating", "credentials": {"keyauth": keyauth}}),
    )
    .await;
}

/// Issue #7715: with the default cap of 2 and two stored keys, the refused
/// append reports the stored count (2), not the post-append length (3), and
/// stores nothing.
#[tokio::test]
async fn credential_cap_refusal_reports_the_stored_count() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_rotating_consumer(&base, &[ENTRY_A, ENTRY_B]).await;

    let refused = send(
        Method::POST,
        &base,
        "/consumers/rotating/credentials/keyauth",
        &admin_token(),
        None,
        Some(&json!({"key": ENTRY_C})),
    )
    .await;
    assert_eq!(refused.status, 400, "over-cap append: {}", refused.body);
    assert_eq!(
        refused.body["error"].as_str().unwrap_or_default(),
        "Cannot exceed 2 credentials per type (currently 2; this append would make 3)",
    );
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_A, ENTRY_B],
        "a refused append stores nothing"
    );
}

/// The race from issue #7393. The operator reads `[A, B]` and selects index 0
/// to revoke A. Before the delete lands, automation removes A and appends C,
/// so index 0 is now B. The operator's delete carries the tag of the read it
/// selected from and is refused; without it Edge would revoke B and report
/// success. A fresh read then removes exactly the selected entry.
#[tokio::test]
async fn indexed_credential_delete_with_a_stale_tag_removes_nothing() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_rotating_consumer(&base, &[ENTRY_A, ENTRY_B]).await;

    let operator_read = get(&base, ROTATING_PATH).await;
    let stale = operator_read.etag.expect("consumer GET issues an ETag");

    // Concurrent automation, unconditioned: remove A, append C.
    let removed = send(
        Method::DELETE,
        &base,
        "/consumers/rotating/credentials/keyauth/0",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(removed.status, 200, "automation delete: {}", removed.body);
    let appended = send(
        Method::POST,
        &base,
        "/consumers/rotating/credentials/keyauth",
        &admin_token(),
        None,
        Some(&json!({"key": ENTRY_C})),
    )
    .await;
    assert_eq!(appended.status, 200, "automation append: {}", appended.body);
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_B, ENTRY_C],
        "automation left B at index 0"
    );

    let refused = send(
        Method::DELETE,
        &base,
        "/consumers/rotating/credentials/keyauth/0",
        &admin_token(),
        Some(&stale),
        None,
    )
    .await;
    assert_eq!(
        refused.status, 412,
        "stale indexed delete: {}",
        refused.body
    );
    let message = refused.body["error"].as_str().unwrap_or_default();
    assert!(
        message.contains("rotating") && message.contains("re-read"),
        "the refusal names the consumer and the recovery: {message}"
    );
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_B, ENTRY_C],
        "a refused indexed delete must not remove any entry"
    );

    // Re-read and select again: index 1 is C now, and only C goes.
    let fresh = get(&base, ROTATING_PATH)
        .await
        .etag
        .expect("consumer GET issues an ETag");
    assert_ne!(fresh, stale, "the credential writes advanced the tag");
    let deleted = send(
        Method::DELETE,
        &base,
        "/consumers/rotating/credentials/keyauth/1",
        &admin_token(),
        Some(&fresh),
        None,
    )
    .await;
    assert_eq!(
        deleted.status, 200,
        "current indexed delete: {}",
        deleted.body
    );
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_B],
        "the conditioned delete removes exactly the selected entry"
    );
}

/// The comparison and the removal run under the namespace admission lease, so
/// two indexed deletes holding one tag cannot both commit (each would
/// otherwise remove a different entry from the same read).
///
/// Competing credential writes can also be refused before admission with the
/// documented namespace-fence `503` (`Retry-After: 1`, "Namespace mutation is
/// temporarily unavailable; retry later"): the mTLS DNS admission guard is
/// claimed fail-fast and a writer that reaches it while the previous one is
/// still releasing it is told to retry. That answer writes nothing, so each
/// writer retries it, as a client would, and the test still requires exactly
/// one commit across every final answer. Any other `503` fails the test.
#[tokio::test]
async fn concurrent_indexed_deletes_holding_one_tag_commit_exactly_once() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_rotating_consumer(&base, &[ENTRY_A, ENTRY_B]).await;
    let tag = get(&base, ROTATING_PATH)
        .await
        .etag
        .expect("consumer GET issues an ETag");

    // Spawn every writer before awaiting any, and release them together, so
    // the deletes really compete for the comparison (review sol F2).
    let start = Arc::new(tokio::sync::Barrier::new(4));
    let writers: Vec<_> = (0..4)
        .map(|_| {
            let base = base.clone();
            let tag = tag.clone();
            let start = start.clone();
            tokio::spawn(async move {
                start.wait().await;
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    let reply = send(
                        Method::DELETE,
                        &base,
                        "/consumers/rotating/credentials/keyauth/0",
                        &admin_token(),
                        Some(&tag),
                        None,
                    )
                    .await;
                    let fence_contention = reply.status == 503
                        && reply.body["error"]
                            == crate::common::scheduled_scaling::NAMESPACE_FENCE_RETRY_MESSAGE;
                    if !fence_contention || tokio::time::Instant::now() >= deadline {
                        return (reply.status, reply.body);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
        })
        .collect();
    let mut accepted = 0;
    for writer in writers {
        match writer.await.expect("writer task") {
            (200, _) => accepted += 1,
            (412, _) => {}
            (other, body) => panic!("unexpected status {other}: {body}"),
        }
    }
    assert_eq!(accepted, 1, "exactly one conditioned delete commits");
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_B],
        "only the entry selected from the tagged read was removed"
    );
}

/// `PUT`, `POST` and per-type `DELETE` on the credential sub-route take the
/// same Consumer tag: stale is `412` with nothing written, current succeeds,
/// and a malformed header is `400` rather than treated as absent.
#[tokio::test]
async fn credential_sub_routes_evaluate_the_consumer_tag() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_rotating_consumer(&base, &[ENTRY_A]).await;
    let stale = get(&base, ROTATING_PATH)
        .await
        .etag
        .expect("consumer GET issues an ETag");
    // Any change to the Consumer advances the tag, not only credential writes.
    // The redaction placeholder keeps the stored entry across the whole PUT.
    let edited = send(
        Method::PUT,
        &base,
        ROTATING_PATH,
        &admin_token(),
        None,
        Some(&json!({
            "id": "rotating",
            "username": "rotating",
            "custom_id": "changed",
            "credentials": {"keyauth": [{"key": "[REDACTED]"}]},
        })),
    )
    .await;
    assert_eq!(edited.status, 200, "{}", edited.body);
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_A],
        "the metadata edit kept the stored entry"
    );

    let path = "/consumers/rotating/credentials/keyauth";
    let cases = [
        (Method::PUT, Some(json!([{"key": ENTRY_D}]))),
        (Method::POST, Some(json!({"key": ENTRY_D}))),
        (Method::DELETE, None),
    ];
    for (method, body) in &cases {
        let refused = send(
            method.clone(),
            &base,
            path,
            &admin_token(),
            Some(&stale),
            body.as_ref(),
        )
        .await;
        assert_eq!(refused.status, 412, "{method} stale: {}", refused.body);
        let malformed = send(
            method.clone(),
            &base,
            path,
            &admin_token(),
            Some("unquoted"),
            body.as_ref(),
        )
        .await;
        assert_eq!(
            malformed.status, 400,
            "{method} malformed: {}",
            malformed.body
        );
        assert!(
            stored_entries(db.as_ref()).await == [ENTRY_A],
            "a refused {method} must not change the credentials"
        );
    }

    let current = get(&base, ROTATING_PATH).await.etag.expect("tag");
    let appended = send(
        Method::POST,
        &base,
        path,
        &admin_token(),
        Some(&current),
        Some(&json!({"key": ENTRY_B})),
    )
    .await;
    assert_eq!(appended.status, 200, "current append: {}", appended.body);
    let current = get(&base, ROTATING_PATH).await.etag.expect("tag");
    let replaced = send(
        Method::PUT,
        &base,
        path,
        &admin_token(),
        Some(&current),
        Some(&json!([{"key": ENTRY_C}])),
    )
    .await;
    assert_eq!(replaced.status, 200, "current replace: {}", replaced.body);
    assert!(
        stored_entries(db.as_ref()).await == [ENTRY_C],
        "the conditioned replace stored its body"
    );
    let removed = send(Method::DELETE, &base, path, &admin_token(), Some("*"), None).await;
    assert_eq!(removed.status, 204, "star delete: {}", removed.body);
    assert!(stored_entries(db.as_ref()).await.is_empty());

    // The role gate still answers before the header is parsed.
    let operator = token_with_role(JWT_SECRET, "operator");
    let gated = send(
        Method::DELETE,
        &base,
        "/consumers/rotating/credentials/keyauth/0",
        &operator,
        Some("unquoted"),
        None,
    )
    .await;
    assert_eq!(gated.status, 403, "{}", gated.body);
}

#[tokio::test]
async fn consumer_verification_is_complete_admin_only_and_uses_the_existing_tag() {
    let (_dir, base, _shutdown) = serve().await;
    create(
        &base,
        "/consumers",
        json!({
            "id": "verified", "username": "verified",
            "credentials": {"jwt": [{"secret": "first-credential-secret-at-least-32-characters"},
                {"secret": "second-credential-secret-at-least-32-characters"}]}
        }),
    )
    .await;
    let redacted = get(&base, "/consumers/verified").await;
    let complete = get(&base, "/consumers/verified/verification").await;
    assert_eq!(complete.status, 200, "{}", complete.body);
    assert_eq!(complete.etag, redacted.etag);
    assert_eq!(
        complete.body["credentials"]["jwt"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        complete.body["credentials"]["jwt"][1]["secret"],
        "second-credential-secret-at-least-32-characters"
    );
    assert_ne!(redacted.body["credentials"], complete.body["credentials"]);
    for role in ["viewer", "operator"] {
        let denied = send(
            Method::GET,
            &base,
            "/consumers/verified/verification",
            &token_with_role(JWT_SECRET, role),
            None,
            None,
        )
        .await;
        assert_eq!(denied.status, 403, "{role}: {}", denied.body);
        assert!(!denied.body.to_string().contains("credential-secret"));
        assert!(denied.etag.is_none());
    }
    let denied = send(
        Method::GET,
        &base,
        "/consumers/verified/verification",
        "",
        None,
        None,
    )
    .await;
    assert_eq!(denied.status, 401);
    let backup = get(&base, "/backup?conditional=true").await;
    assert_eq!(backup.status, 200, "{}", backup.body);
    assert_eq!(
        backup.body["version"],
        ferrum_edge::config::types::CURRENT_CONFIG_VERSION
    );
    assert_eq!(backup.body["consumers"][0], complete.body);
    assert_eq!(
        backup.body["conditional"]["row_etags"]["consumers"]["verified"],
        complete.etag.unwrap()
    );
    let changed = send(
        Method::PUT,
        &base,
        "/consumers/verified",
        &admin_token(),
        redacted.etag.as_deref(),
        Some(&json!({"username": "verified", "credentials": {"jwt": [
            {"secret": "replacement-credential-secret-at-least-32-characters"}
        ]}})),
    )
    .await;
    assert_eq!(changed.status, 200, "{}", changed.body);
    let stale = send(
        Method::PUT,
        &base,
        "/consumers/verified",
        &admin_token(),
        redacted.etag.as_deref(),
        Some(&complete.body),
    )
    .await;
    assert_eq!(stale.status, 412, "{}", stale.body);
}

#[tokio::test]
async fn conditional_reads_preserve_historical_credential_fields_and_shapes() {
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let consumer: ferrum_edge::config::types::Consumer = serde_json::from_value(json!({
        "id": "historical", "username": "historical",
        "credentials": {
            "jwt": [{"secret": "historical-jwt-secret-with-at-least-32-characters",
                "algorithm": "HS256"}],
            "hmac_auth": {"secret": "historical-hmac-secret-with-at-least-32-characters"},
            "custom_auth": {"opaque_stored_field": "historical-custom-value"}
        }
    }))
    .unwrap();
    // Model an older stored row that current HTTP admission would reject. The
    // conditional verification and snapshot paths read the authoritative raw
    // row, so they retain these stored credentials exactly. Archival `/backup`
    // follows the released full-config load path: `quarantine_invalid_hmac_credentials`
    // strips this legacy non-array `hmac_auth` before the canonical wrapper is
    // serialized. Keep that fail-closed quarantine contract intact.
    db.create_consumer(&consumer).await.unwrap();
    let (base, _shutdown) = start_admin(admin_state(db, JWT_SECRET)).await;
    let complete = get(&base, "/consumers/historical/verification").await;
    assert_eq!(complete.status, 200, "{}", complete.body);
    assert_eq!(complete.body, serde_json::to_value(&consumer).unwrap());
    assert_eq!(
        complete.body["credentials"],
        json!({
            "jwt": [{
                "secret": "historical-jwt-secret-with-at-least-32-characters",
                "algorithm": "HS256"
            }],
            "hmac_auth": {
                "secret": "historical-hmac-secret-with-at-least-32-characters"
            },
            "custom_auth": {"opaque_stored_field": "historical-custom-value"}
        })
    );
    let backup = get(&base, "/backup?conditional=true").await;
    assert_eq!(backup.status, 200, "{}", backup.body);
    assert_eq!(backup.body["consumers"][0], complete.body);
    assert_eq!(
        backup.body["consumers"][0]["credentials"],
        complete.body["credentials"]
    );
    assert_eq!(
        backup.body["conditional"]["row_etags"]["consumers"]["historical"],
        complete.etag.unwrap()
    );
    let archival = get(&base, "/backup").await;
    assert_eq!(archival.status, 200, "{}", archival.body);
    assert!(
        !archival.body["consumers"][0]["credentials"]
            .as_object()
            .unwrap()
            .contains_key("hmac_auth"),
        "archival export omits the non-array hmac_auth credential quarantined during config load"
    );
    assert_eq!(
        archival.body["consumers"][0]["credentials"],
        json!({
            "jwt": [{"secret": "historical-jwt-secret-with-at-least-32-characters"}],
            "custom_auth": [{"opaque_stored_field": "historical-custom-value"}]
        })
    );
}

#[tokio::test]
async fn conditional_backup_tags_match_every_complete_row_and_noop_keeps_revision() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("backend.internal", 30_000)).await;
    create(
        &base,
        "/upstreams",
        json!({"id": "tagged-upstream", "targets": [
            {"host": "upstream.internal", "port": 8080}
        ]}),
    )
    .await;
    create(
        &base,
        "/plugins/config",
        json!({"id": "tagged-plugin", "plugin_name": "cors",
            "scope": "global", "config": {"allowed_origins": ["https://example.com"]}
        }),
    )
    .await;
    let backup = get(&base, "/backup?conditional=true").await;
    assert_eq!(backup.status, 200, "{}", backup.body);
    assert_eq!(
        backup.body["conditional"]["namespace_etag"],
        backup.etag.as_deref().unwrap()
    );
    for (section, prefix) in [
        ("proxies", "/proxies"),
        ("upstreams", "/upstreams"),
        ("plugin_configs", "/plugins/config"),
    ] {
        for row in backup.body[section].as_array().unwrap() {
            let id = row["id"].as_str().unwrap();
            let read = get(&base, &format!("{prefix}/{id}")).await;
            assert_eq!(read.status, 200);
            assert_eq!(row, &read.body);
            assert_eq!(
                backup.body["conditional"]["row_etags"][section][id],
                read.etag.unwrap()
            );
        }
    }
    assert!(
        get(&base, "/backup")
            .await
            .body
            .get("conditional")
            .is_none()
    );
    assert_eq!(
        get(&base, "/backup?conditional=true").await.etag,
        backup.etag
    );
    let missing = send(
        Method::DELETE,
        &base,
        "/consumers/missing",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(missing.status, 404);
    assert_eq!(
        get(&base, "/backup?conditional=true").await.etag,
        backup.etag
    );
    for path in [
        "/backup?conditional=true&resources=proxies",
        "/backup?conditional=maybe",
        "/backup?conditional=true&conditional=false",
    ] {
        assert_eq!(get(&base, path).await.status, 400, "{path}");
    }
}

#[tokio::test]
async fn concurrent_conditional_restores_have_one_winner_and_preserve_the_winner() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("original.internal", 30_000)).await;
    let opened = get(&base, "/backup?conditional=true").await;
    let tag = opened.etag.unwrap();
    let mut first = opened.body.clone();
    let mut second = opened.body;
    first["proxies"][0]["backend_host"] = json!("first.internal");
    second["proxies"][0]["backend_host"] = json!("second.internal");
    let bearer = admin_token();
    let (a, b) = tokio::join!(
        send(
            Method::POST,
            &base,
            "/restore?confirm=true",
            &bearer,
            Some(&tag),
            Some(&first),
        ),
        send(
            Method::POST,
            &base,
            "/restore?confirm=true",
            &bearer,
            Some(&tag),
            Some(&second),
        ),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [200, 412],
        "first: {}; second: {}",
        a.body,
        b.body
    );
    let expected = if a.status == 200 {
        "first.internal"
    } else {
        "second.internal"
    };
    assert_eq!(
        get(&base, "/proxies/shared-proxy").await.body["backend_host"],
        expected
    );
}

#[tokio::test]
async fn namespace_revision_fences_other_resource_changes_and_delete_recreate() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("original.internal", 30_000)).await;
    let opened = get(&base, "/backup?conditional=true").await;
    create(
        &base,
        "/consumers",
        json!({"id": "intervening", "username": "intervening"}),
    )
    .await;
    let stale = send(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        opened.etag.as_deref(),
        Some(&opened.body),
    )
    .await;
    assert_eq!(stale.status, 412, "{}", stale.body);
    let deleted = send(
        Method::DELETE,
        &base,
        "/consumers/intervening",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    // Content returned to its previous state, but the durable change watermark
    // prevents the old namespace token from becoming authoritative again.
    let stale = send(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        opened.etag.as_deref(),
        Some(&opened.body),
    )
    .await;
    assert_eq!(stale.status, 412);
    assert_eq!(
        get(&base, "/proxies/shared-proxy").await.body["backend_host"],
        "original.internal"
    );
}

#[tokio::test]
async fn conditional_restore_rolls_back_all_phases_and_checks_empty_replacements() {
    use ferrum_edge::_test_support::{
        AtomicBatchFault, AtomicBatchPhase, set_atomic_batch_fault_for_test,
    };

    let namespace = format!("restore-{}", uuid::Uuid::new_v4());
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let created = send_ns(
        Method::POST,
        &base,
        "/proxies",
        &admin_token(),
        None,
        Some(&proxy("original.internal", 30_000)),
        &namespace,
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.body);
    let opened = get_ns(&base, "/backup?conditional=true", &namespace).await;
    let snapshot = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .representation()
        .unwrap();
    set_atomic_batch_fault_for_test(
        &namespace,
        Some(AtomicBatchFault::new(AtomicBatchPhase::Commit, 0)),
    );
    let mut replacement = opened.body.clone();
    replacement["proxies"][0]["backend_host"] = json!("replacement.internal");
    let failed = send_ns(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        opened.etag.as_deref(),
        Some(&replacement),
        &namespace,
    )
    .await;
    set_atomic_batch_fault_for_test(&namespace, None);
    assert_eq!(failed.status, 503, "{}", failed.body);
    assert_eq!(
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .representation()
            .unwrap(),
        snapshot
    );
    assert_eq!(
        get_ns(&base, "/backup?conditional=true", &namespace)
            .await
            .etag,
        opened.etag
    );
    let empty = json!({});
    for (tag, status) in [
        ("*".to_string(), 400),
        (format!("W/{}", opened.etag.as_ref().unwrap()), 412),
        ("unquoted".to_string(), 400),
    ] {
        let refused = send_ns(
            Method::POST,
            &base,
            "/restore?confirm=true",
            &admin_token(),
            Some(&tag),
            Some(&empty),
            &namespace,
        )
        .await;
        assert_eq!(refused.status, status, "{}", refused.body);
    }
    let cleared = send_ns(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        opened.etag.as_deref(),
        Some(&empty),
        &namespace,
    )
    .await;
    assert_eq!(cleared.status, 200, "{}", cleared.body);
    assert_eq!(
        get_ns(&base, "/proxies/shared-proxy", &namespace)
            .await
            .status,
        404
    );
    let current = get_ns(&base, "/backup?conditional=true", &namespace).await;
    let noop = send_ns(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        current.etag.as_deref(),
        Some(&empty),
        &namespace,
    )
    .await;
    assert_eq!(noop.status, 200, "{}", noop.body);
    assert_eq!(
        get_ns(&base, "/backup?conditional=true", &namespace)
            .await
            .etag,
        current.etag
    );
}

/// A restore attaches a proxy-scoped plugin to the proxy its `proxy_id` names,
/// so admission checks that attachment although the proxy does not list it.
#[tokio::test]
async fn a_restore_checks_the_attachment_a_proxy_scoped_plugin_implies() {
    let (_dir, base, _shutdown) = serve().await;
    create(&base, "/proxies", proxy("original.internal", 30_000)).await;
    let opened = get(&base, "/backup?conditional=true").await;
    let restore = async |if_match: Option<&str>, plugin_name: &str, config: Value| {
        let payload = json!({
            "proxies": [proxy("replacement.internal", 30_000)],
            "plugin_configs": [{
                "id": "implied",
                "plugin_name": plugin_name,
                "scope": "proxy",
                "proxy_id": "shared-proxy",
                "enabled": true,
                "config": config,
            }],
        });
        send(
            Method::POST,
            &base,
            "/restore?confirm=true",
            &admin_token(),
            if_match,
            Some(&payload),
        )
        .await
    };

    // `udp_rate_limiting` has no effect on an HTTP proxy.
    for if_match in [None, opened.etag.as_deref()] {
        let config = json!({"datagrams_per_second": 100});
        let refused = restore(if_match, "udp_rate_limiting", config).await;
        assert_eq!(refused.status, 400, "{if_match:?}: {}", refused.body);
        let errors = refused.body["validation_errors"].to_string();
        assert!(errors.contains("udp_rate_limiting"), "{errors}");
        assert_eq!(
            get(&base, "/backup?conditional=true").await.etag,
            opened.etag,
            "nothing was replaced"
        );
    }

    let config = json!({"allowed_origins": ["https://app.example.com"]});
    let restored = restore(opened.etag.as_deref(), "cors", config).await;
    assert_eq!(restored.status, 200, "{}", restored.body);
    let stored = get(&base, "/proxies/shared-proxy").await;
    assert_eq!(stored.body["backend_host"], "replacement.internal");
    assert_eq!(
        stored.body["plugins"],
        json!([{"plugin_config_id": "implied"}])
    );
}

#[tokio::test]
async fn standalone_mongo_refuses_conditional_snapshots_and_restore_without_io() {
    use ferrum_edge::config::db_backend::{
        AtomicBatchGraph, BatchConfigWriteMode, ConditionalNamespaceRestore,
        NamespaceConfigAdmissionLeaseRef, SnapshotDigest, atomic_batch_unsupported,
    };

    let store = ferrum_edge::_test_support::mongo_store_new_unconnected_for_test(vec![]).unwrap();
    let error = match store.load_conditional_namespace_snapshot("ferrum").await {
        Ok(_) => panic!("standalone snapshot must be refused"),
        Err(error) => error,
    };
    assert!(atomic_batch_unsupported(&error).is_some());
    let expected = SnapshotDigest::of_representation(&json!({})).unwrap();
    let restore = ConditionalNamespaceRestore {
        graph: AtomicBatchGraph {
            namespace: "ferrum",
            consumers: &[],
            upstreams: &[],
            proxies: &[],
            plugin_configs: &[],
            admission_lease: Some(NamespaceConfigAdmissionLeaseRef {
                owner: "test-owner",
                generation: 1,
            }),
        },
        expected,
        api_specs: &[],
        gateway_trust_bundles: None,
        namespace_registry: None,
    };
    let error = store
        .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap_err();
    assert!(atomic_batch_unsupported(&error).is_some());
    let (base, _shutdown) = start_admin(admin_state(Arc::new(store), JWT_SECRET)).await;
    assert_eq!(get(&base, "/backup?conditional=true").await.status, 501);
    let refused = send(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        Some("\"namespace-tag\""),
        Some(&json!({})),
    )
    .await;
    assert_eq!(refused.status, 501, "{}", refused.body);
}

#[tokio::test]
async fn conditional_snapshot_covers_spec_document_only_changes_and_restores_ownership() {
    let (_dir, base, _shutdown) = serve().await;
    let mut document = json!({
        "openapi": "3.0.3", "info": {"title": "Conditional spec", "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "spec-proxy", "listen_path": "/spec",
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-upstream": {"id": "spec-upstream", "targets": [
            {"host": "backend.example.com", "port": 8080}
        ]}
    });
    let imported = send(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&document),
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let opened = get(&base, "/backup?conditional=true").await;
    let spec_id = opened.body["api_specs"]["items"][0]["id"].as_str().unwrap();
    document["info"]["description"] = json!("Document metadata changed; resources unchanged");
    let updated = send(
        Method::PUT,
        &base,
        &format!("/api-specs/{spec_id}"),
        &admin_token(),
        None,
        Some(&document),
    )
    .await;
    assert_eq!(updated.status, 200, "{}", updated.body);
    let current = get(&base, "/backup?conditional=true").await;
    assert_eq!(
        opened.body["conditional"]["row_etags"],
        current.body["conditional"]["row_etags"]
    );
    assert_ne!(opened.etag, current.etag, "spec-only metadata is covered");
    let stale = send(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        opened.etag.as_deref(),
        Some(&opened.body),
    )
    .await;
    assert_eq!(stale.status, 412, "{}", stale.body);
    let restored = send(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &admin_token(),
        current.etag.as_deref(),
        Some(&current.body),
    )
    .await;
    assert_eq!(restored.status, 200, "{}", restored.body);
    let after = get(&base, "/backup?conditional=true").await;
    assert_eq!(after.body["api_specs"], current.body["api_specs"]);
    assert_eq!(after.body["proxies"][0]["api_spec_id"], spec_id);
    assert_eq!(after.body["upstreams"][0]["api_spec_id"], spec_id);
}

/// Exercise the store boundary directly: the snapshot can change after a
/// handler has verified its token, and the transaction must still refuse it.
async fn assert_transaction_precondition(db: &dyn DatabaseBackend) {
    use ferrum_edge::config::db_backend::{
        AtomicBatchGraph, BatchConfigWriteMode, ConditionalNamespaceRestore,
        NamespaceConfigAdmissionLeaseRef, NamespacePreconditionFailed,
        is_batch_admission_lease_lost,
    };
    use ferrum_edge::config::types::Consumer;

    let namespace = format!("transaction-{}", uuid::Uuid::new_v4());
    assert_eq!(
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .config
            .version,
        ferrum_edge::config::types::CURRENT_CONFIG_VERSION
    );
    let expected = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    let consumer: Consumer = serde_json::from_value(json!({
        "namespace": namespace, "id": "concurrent", "username": "concurrent"
    }))
    .unwrap();
    db.create_consumer(&consumer).await.unwrap();
    let owner = uuid::Uuid::new_v4().to_string();
    let generation = db
        .try_acquire_namespace_config_admission_lease(&namespace, &owner)
        .await
        .unwrap()
        .unwrap();
    let mut restore = ConditionalNamespaceRestore {
        graph: AtomicBatchGraph {
            namespace: &namespace,
            consumers: &[],
            upstreams: &[],
            proxies: &[],
            plugin_configs: &[],
            admission_lease: Some(NamespaceConfigAdmissionLeaseRef {
                owner: &owner,
                generation,
            }),
        },
        expected,
        api_specs: &[],
        gateway_trust_bundles: None,
        namespace_registry: None,
    };
    let error = db
        .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap_err();
    assert!(
        error
            .chain()
            .any(|cause| cause.is::<NamespacePreconditionFailed>())
    );
    assert!(
        db.get_consumer(&namespace, "concurrent")
            .await
            .unwrap()
            .is_some()
    );
    let current = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    // A matching state with a released admission lease cannot commit either.
    assert!(
        db.release_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap()
    );
    restore.expected = current;
    let error = db
        .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap_err();
    assert!(is_batch_admission_lease_lost(&error), "{error}");
    assert_eq!(
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .digest()
            .unwrap(),
        current
    );
    let generation = db
        .try_acquire_namespace_config_admission_lease(&namespace, &owner)
        .await
        .unwrap()
        .unwrap();
    restore.graph.admission_lease = Some(NamespaceConfigAdmissionLeaseRef {
        owner: &owner,
        generation,
    });
    db.restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap();
    assert!(
        db.get_consumer(&namespace, "concurrent")
            .await
            .unwrap()
            .is_none()
    );
    let empty = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    assert_ne!(empty, current);
    let error = db
        .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap_err();
    assert!(
        error
            .chain()
            .any(|cause| cause.is::<NamespacePreconditionFailed>())
    );
    // An empty-to-empty replacement still checks the state and lease, but it
    // must not fabricate a resource change or advance the namespace watermark.
    restore.expected = empty;
    db.restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap();
    assert_eq!(
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .digest()
            .unwrap(),
        empty
    );
    assert!(
        db.release_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap()
    );
}

/// The store checks the replacement itself, whatever its caller has checked.
async fn assert_conditional_restore_checks_plugin_attachments(db: &dyn DatabaseBackend) {
    use ferrum_edge::config::db_backend::{
        AtomicBatchGraph, BatchConfigWriteMode, ConditionalNamespaceRestore,
        NamespaceConfigAdmissionLeaseRef,
    };
    use ferrum_edge::config::types::{PluginConfig, Proxy};

    let namespace = format!("attachment-{}", uuid::Uuid::new_v4());
    let digest = async || {
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .digest()
            .unwrap()
    };
    let http_proxy = |plugins: Value| -> Proxy {
        serde_json::from_value(json!({
            "namespace": namespace,
            "id": "web",
            "listen_path": "/web",
            "backend_scheme": "http",
            "backend_host": "backend.internal",
            "backend_port": 8080,
            "plugins": plugins,
        }))
        .unwrap()
    };
    let plugin = |fields: Value| -> PluginConfig {
        let mut plugin = json!({"namespace": namespace, "id": "limit", "enabled": true});
        let fields = fields.as_object().unwrap().clone();
        plugin.as_object_mut().unwrap().extend(fields);
        serde_json::from_value(plugin).unwrap()
    };
    let listed = json!([{"plugin_config_id": "limit"}]);
    let udp_limit = json!({"datagrams_per_second": 100});

    let owner = uuid::Uuid::new_v4().to_string();
    let generation = db
        .try_acquire_namespace_config_admission_lease(&namespace, &owner)
        .await
        .unwrap()
        .unwrap();
    let empty = digest().await;
    // `udp_rate_limiting` has no effect on an HTTP proxy, listed or implied.
    for (proxy, plugin, is_accepted) in [
        (
            http_proxy(listed.clone()),
            plugin(json!({
                "plugin_name": "udp_rate_limiting", "scope": "proxy_group", "config": udp_limit,
            })),
            false,
        ),
        (
            http_proxy(json!([])),
            plugin(json!({
                "plugin_name": "udp_rate_limiting", "scope": "proxy", "proxy_id": "web",
                "config": udp_limit,
            })),
            false,
        ),
        (
            http_proxy(listed),
            plugin(json!({
                "plugin_name": "cors", "scope": "proxy_group",
                "config": {"allowed_origins": ["https://app.example.com"]},
            })),
            true,
        ),
    ] {
        let restore = ConditionalNamespaceRestore {
            graph: AtomicBatchGraph {
                namespace: &namespace,
                consumers: &[],
                upstreams: &[],
                proxies: std::slice::from_ref(&proxy),
                plugin_configs: std::slice::from_ref(&plugin),
                admission_lease: Some(NamespaceConfigAdmissionLeaseRef {
                    owner: &owner,
                    generation,
                }),
            },
            expected: empty,
            api_specs: &[],
            gateway_trust_bundles: None,
            namespace_registry: None,
        };
        let restored = db
            .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
            .await;
        let scope = &plugin.scope;
        if is_accepted {
            restored.expect("a plugin that applies to the proxy is restored");
            assert_ne!(digest().await, empty);
        } else {
            let error = restored.expect_err("the attachment must be refused");
            assert!(
                format!("{error:#}").contains("udp_rate_limiting"),
                "{scope:?}: {error:#}"
            );
            assert_eq!(digest().await, empty, "{scope:?}: nothing is stored");
        }
    }
    assert!(
        db.release_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap()
    );
}

/// Whatever the server's SQL mode, MySQL must refuse a value that is too long for
/// its column instead of cutting it: the cut row could not be read again.
async fn assert_mysql_refuses_values_too_long_for_a_column(db: &DatabaseStore, url: &str) {
    use ferrum_edge::config::types::Proxy;
    use sqlx::{Connection, Executor, Row};

    let mut connection = sqlx::AnyConnection::connect(url).await.unwrap();
    connection
        .execute("SET SESSION sql_mode = ''")
        .await
        .unwrap();
    connection
        .execute(ferrum_edge::_test_support::MYSQL_STRICT_MODE_SQL)
        .await
        .unwrap();
    let mode: String = connection
        .fetch_one("SELECT CAST(@@SESSION.sql_mode AS CHAR) AS mode")
        .await
        .unwrap()
        .get("mode");
    assert!(mode.contains("STRICT_TRANS_TABLES"), "{mode}");
    connection.close().await.unwrap();

    let namespace = format!("too-long-{}", uuid::Uuid::new_v4());
    let proxy: Proxy = serde_json::from_value(json!({
        "namespace": namespace,
        "id": "p1",
        "listen_path": "/p1",
        "backend_scheme": "http",
        "backend_host": "backend.internal",
        "backend_port": 8080,
        // More than the 65,535 bytes of a TEXT column.
        "allowed_methods": vec!["GET"; 11_000],
    }))
    .unwrap();
    db.create_proxy(&proxy)
        .await
        .expect_err("the value does not fit its column");
    assert!(db.get_proxy(&namespace, "p1").await.unwrap().is_none());
}

/// Batch admission validates the graph the batch commits, including each
/// proxy-scoped config's implied association with its `proxy_id` (issue
/// #6070). A proxy-scoped policy whose target proxy does not list it is still
/// attached by persistence, so admission must see it as active: here a
/// `san_dns` policy that makes two stored mTLS identities collide, and a TCP
/// throttle on an HTTP proxy. Both batch entry points must reject the write
/// with nothing durable and no cursor advance.
async fn assert_batch_admission_sees_implied_proxy_associations(db: &dyn DatabaseBackend) {
    use ferrum_edge::config::db_backend::{AtomicBatchGraph, BatchConfigWriteMode};
    use ferrum_edge::config::types::{Consumer, PluginConfig, Proxy};

    let namespace = format!("batch-implied-{}", uuid::Uuid::new_v4());
    let proxy: Proxy = serde_json::from_value(json!({
        "namespace": namespace,
        "id": "p",
        "listen_path": "/p",
        "backend_scheme": "http",
        "backend_host": "backend.internal",
        "backend_port": 8080,
    }))
    .unwrap();
    let consumer = |id: &str, identity: &str| -> Consumer {
        serde_json::from_value(json!({
            "namespace": namespace,
            "id": id,
            "username": id,
            "credentials": { "mtls_auth": [{ "identity": identity }] },
        }))
        .unwrap()
    };
    let seed_consumers = [
        consumer("upper", "Svc.Example"),
        consumer("lower", "svc.example"),
    ];
    let seed = AtomicBatchGraph {
        namespace: &namespace,
        consumers: &seed_consumers,
        upstreams: &[],
        proxies: std::slice::from_ref(&proxy),
        plugin_configs: &[],
        admission_lease: None,
    };
    db.batch_create_config_graph_atomically(&seed, &BatchConfigWriteMode::Admission)
        .await
        .expect("case-variant identities are allowed while no san_dns policy is effective");

    let proxy_scoped = |id: &str, plugin_name: &str, config: serde_json::Value| -> PluginConfig {
        serde_json::from_value(json!({
            "namespace": namespace,
            "id": id,
            "plugin_name": plugin_name,
            "config": config,
            "scope": "proxy",
            "proxy_id": "p",
        }))
        .unwrap()
    };
    let rejected = [
        proxy_scoped("dns", "mtls_auth", json!({ "cert_field": "san_dns" })),
        proxy_scoped(
            "throttle",
            "tcp_connection_throttle",
            json!({ "max_connections_per_key": 10 }),
        ),
    ];
    for config in &rejected {
        let before = db.latest_change_sequence(&namespace).await.unwrap();
        let graph = AtomicBatchGraph {
            namespace: &namespace,
            consumers: &[],
            upstreams: &[],
            proxies: &[],
            plugin_configs: std::slice::from_ref(config),
            admission_lease: None,
        };
        assert!(
            db.batch_create_config_graph_atomically(&graph, &BatchConfigWriteMode::Admission)
                .await
                .is_err(),
            "atomic batch must reject {:?} once attached to p",
            config.id
        );
        assert!(
            db.batch_create_plugin_configs(
                std::slice::from_ref(config),
                &BatchConfigWriteMode::Admission
            )
            .await
            .is_err(),
            "per-family batch must reject {:?} once attached to p",
            config.id
        );
        assert!(
            db.get_plugin_config(&namespace, &config.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.get_proxy(&namespace, "p")
                .await
                .unwrap()
                .expect("proxy exists")
                .plugins
                .is_empty()
        );
        assert_eq!(db.latest_change_sequence(&namespace).await.unwrap(), before);
    }
}

/// `POST /batch` and conditional restore persist a proxy-scoped plugin
/// config's implied association with its `proxy_id` inside the same
/// transaction on every backend (issue #4611). The runtime only applies a
/// config the proxy lists, so a batched proxy-scoped auth plugin that SQL
/// attaches but MongoDB does not would be silently unenforced on MongoDB.
async fn assert_batch_proxy_scoped_plugin_association_parity(db: &dyn DatabaseBackend) {
    use ferrum_edge::_test_support::{
        AtomicBatchFault, AtomicBatchPhase, set_atomic_batch_fault_for_test,
    };
    use ferrum_edge::config::db_backend::{
        AtomicBatchGraph, BatchConfigWriteMode, ConditionalNamespaceRestore,
        NamespaceConfigAdmissionLeaseRef,
    };
    use ferrum_edge::config::types::{PluginConfig, Proxy};

    let namespace = format!("batch-assoc-{}", uuid::Uuid::new_v4());
    let proxy = |id: &str, plugins: &[&str]| -> Proxy {
        serde_json::from_value(json!({
            "namespace": namespace,
            "id": id,
            "listen_path": format!("/{id}"),
            "backend_scheme": "http",
            "backend_host": "backend.internal",
            "backend_port": 8080,
            "plugins": plugins
                .iter()
                .map(|plugin| json!({ "plugin_config_id": plugin }))
                .collect::<Vec<_>>(),
        }))
        .unwrap()
    };
    let plugin = |id: &str, scope: &str, proxy_id: Option<&str>| -> PluginConfig {
        serde_json::from_value(json!({
            "namespace": namespace,
            "id": id,
            "plugin_name": "key_auth",
            "config": {},
            "scope": scope,
            "proxy_id": proxy_id,
        }))
        .unwrap()
    };
    let associations = |proxy: Option<Proxy>| -> Vec<String> {
        let mut ids: Vec<String> = proxy
            .expect("proxy exists")
            .plugins
            .into_iter()
            .map(|association| association.plugin_config_id)
            .collect();
        ids.sort();
        ids
    };
    let batch = |proxies: Vec<Proxy>, plugin_configs: Vec<PluginConfig>| {
        let namespace = namespace.as_str();
        async move {
            let graph = AtomicBatchGraph {
                namespace,
                consumers: &[],
                upstreams: &[],
                proxies: &proxies,
                plugin_configs: &plugin_configs,
                admission_lease: None,
            };
            db.batch_create_config_graph_atomically(&graph, &BatchConfigWriteMode::Admission)
                .await
        }
    };

    // The 2026-10-07 reproduction: a proxy listing only its group config plus
    // a proxy-scoped config targeting it in the same graph. A proxy that
    // already lists its own proxy-scoped config gains no duplicate.
    batch(
        vec![proxy("p6", &["group-b"]), proxy("p7", &["local-p7"])],
        vec![
            plugin("group-b", "proxy_group", None),
            plugin("local-p6", "proxy", Some("p6")),
            plugin("local-p7", "proxy", Some("p7")),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        associations(db.get_proxy(&namespace, "p6").await.unwrap()),
        ["group-b", "local-p6"]
    );
    assert_eq!(
        associations(db.get_proxy(&namespace, "p7").await.unwrap()),
        ["local-p7"]
    );

    // Attaching to an existing proxy outside the graph also records that
    // proxy's config change, so incremental polling republishes it.
    let before = db.latest_change_sequence(&namespace).await.unwrap();
    batch(Vec::new(), vec![plugin("late-p6", "proxy", Some("p6"))])
        .await
        .unwrap();
    assert_eq!(
        associations(db.get_proxy(&namespace, "p6").await.unwrap()),
        ["group-b", "late-p6", "local-p6"]
    );
    let delta = db
        .load_incremental_config(&namespace, before)
        .await
        .unwrap();
    let republished = delta
        .added_or_modified_proxies
        .iter()
        .find(|proxy| proxy.id == "p6")
        .expect("the attached proxy is republished by incremental polling");
    assert!(
        republished
            .plugins
            .iter()
            .any(|association| association.plugin_config_id == "late-p6")
    );

    // The per-family path used by non-conditional restore and import
    // (`persist_payload_resources`) attaches the same way.
    db.batch_create_plugin_configs(
        &[plugin("family-p7", "proxy", Some("p7"))],
        &BatchConfigWriteMode::Admission,
    )
    .await
    .unwrap();
    assert_eq!(
        associations(db.get_proxy(&namespace, "p7").await.unwrap()),
        ["family-p7", "local-p7"]
    );

    // An abort at the final gate rolls the attachment back with the config.
    set_atomic_batch_fault_for_test(
        &namespace,
        Some(AtomicBatchFault::new(AtomicBatchPhase::Commit, 0)),
    );
    let faulted = batch(Vec::new(), vec![plugin("faulted-p6", "proxy", Some("p6"))]).await;
    set_atomic_batch_fault_for_test(&namespace, None);
    assert!(faulted.is_err());
    assert_eq!(
        associations(db.get_proxy(&namespace, "p6").await.unwrap()),
        ["group-b", "late-p6", "local-p6"]
    );
    assert!(
        db.get_plugin_config(&namespace, "faulted-p6")
            .await
            .unwrap()
            .is_none()
    );

    // A proxy-scoped config naming a missing proxy fails the whole graph on
    // every backend (SQL through the `proxy_plugins` foreign key).
    assert!(
        batch(Vec::new(), vec![plugin("orphan", "proxy", Some("missing"))])
            .await
            .is_err()
    );
    assert!(
        db.get_plugin_config(&namespace, "orphan")
            .await
            .unwrap()
            .is_none()
    );

    // Conditional restore replays the same graph writer: a restored
    // proxy-scoped config is attached even when the restored proxy omits it.
    let expected = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    let owner = uuid::Uuid::new_v4().to_string();
    let generation = db
        .try_acquire_namespace_config_admission_lease(&namespace, &owner)
        .await
        .unwrap()
        .unwrap();
    let proxies = [proxy("p6", &[])];
    let plugin_configs = [plugin("local-p6", "proxy", Some("p6"))];
    let restore = ConditionalNamespaceRestore {
        graph: AtomicBatchGraph {
            namespace: &namespace,
            consumers: &[],
            upstreams: &[],
            proxies: &proxies,
            plugin_configs: &plugin_configs,
            admission_lease: Some(NamespaceConfigAdmissionLeaseRef {
                owner: &owner,
                generation,
            }),
        },
        expected,
        api_specs: &[],
        gateway_trust_bundles: None,
        namespace_registry: None,
    };
    db.restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap();
    assert_eq!(
        associations(db.get_proxy(&namespace, "p6").await.unwrap()),
        ["local-p6"]
    );
    assert!(db.get_proxy(&namespace, "p7").await.unwrap().is_none());
    assert!(
        db.release_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap()
    );
}

/// A store that a test damages behind the gateway's back.
enum RawStore {
    Sql(Arc<DatabaseStore>),
    Mongo(mongodb::Database),
}

/// One stored value, as [`RawStore`] reads and writes it.
#[derive(Clone, Debug, PartialEq)]
enum StoredValue {
    Sql(Option<String>),
    Mongo(Option<mongodb::bson::Bson>),
}

/// The columns that hold the namespace and the id of a stored resource. A
/// registry record is its own namespace.
fn stored_key(table: &str) -> (&'static str, &'static str) {
    if table == "namespaces" {
        ("name", "name")
    } else {
        ("namespace", "id")
    }
}

impl RawStore {
    fn text(&self, value: &str) -> StoredValue {
        match self {
            Self::Sql(_) => StoredValue::Sql(Some(value.to_string())),
            Self::Mongo(_) => StoredValue::Mongo(Some(value.into())),
        }
    }

    async fn read(&self, table: &str, field: &str, namespace: &str, id: &str) -> StoredValue {
        use sqlx::Row;

        let (namespace_key, id_key) = stored_key(table);
        match self {
            Self::Sql(store) => {
                let filter = if store.db_type_str() == "postgres" {
                    format!("{namespace_key} = $1 AND {id_key} = $2")
                } else {
                    format!("{namespace_key} = ? AND {id_key} = ?")
                };
                let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT {field} FROM {table} WHERE {filter}"
                )))
                .bind(namespace.to_string())
                .bind(id.to_string())
                .fetch_one(&store.pool())
                .await
                .unwrap();
                StoredValue::Sql(row.try_get::<Option<String>, _>(0).unwrap_or_else(|_| {
                    row.try_get::<Option<Vec<u8>>, _>(0)
                        .unwrap()
                        .map(|bytes| String::from_utf8(bytes).unwrap())
                }))
            }
            Self::Mongo(raw) => {
                let document = raw
                    .collection::<mongodb::bson::Document>(table)
                    .find_one(mongodb::bson::doc! { namespace_key: namespace, id_key: id })
                    .await
                    .unwrap()
                    .unwrap();
                StoredValue::Mongo(document.get(field).cloned())
            }
        }
    }

    async fn write(
        &self,
        table: &str,
        field: &str,
        namespace: &str,
        id: &str,
        value: &StoredValue,
    ) {
        use mongodb::bson::{Document, doc};

        let (namespace_key, id_key) = stored_key(table);
        let written = match (self, value) {
            (Self::Sql(store), StoredValue::Sql(value)) => {
                let assignment = if store.db_type_str() == "postgres" {
                    format!("{field} = $1 WHERE {namespace_key} = $2 AND {id_key} = $3")
                } else {
                    format!("{field} = ? WHERE {namespace_key} = ? AND {id_key} = ?")
                };
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {table} SET {assignment}"
                )))
                .bind(value.clone())
                .bind(namespace.to_string())
                .bind(id.to_string())
                .execute(&store.pool())
                .await
                .unwrap()
                .rows_affected()
            }
            (Self::Mongo(raw), StoredValue::Mongo(value)) => {
                let update = match value {
                    Some(value) => doc! { "$set": { field: value.clone() } },
                    None => doc! { "$unset": { field: "" } },
                };
                raw.collection::<Document>(table)
                    .update_one(doc! { namespace_key: namespace, id_key: id }, update)
                    .await
                    .unwrap()
                    .matched_count
            }
            _ => panic!("the value was read from another store"),
        };
        assert_eq!(written, 1, "{table}.{field} of {id}");
    }
}

const STORED_SECRET: &str = "stored-secret-value";

/// The whole `500` body of a restore that an undecodable resource stops.
fn restore_data_integrity_body(resource_type: &str, resource_id: Option<&str>) -> Value {
    let identity = match resource_id {
        Some(id) => format!("{id:?}"),
        None => "(id unavailable)".to_string(),
    };
    json!({
        "error": "Restore aborted: the prior configuration contains a data-integrity error and could not be snapshotted for rollback. Existing config was NOT deleted; repair the identified stored resource before retrying.",
        "restore_errors": [
            format!("data-integrity failure decoding {resource_type} resource {identity}")
        ],
        "restore_error_details": [data_integrity_detail(resource_type, resource_id)],
        "failure_class": "data_integrity",
    })
}

/// The whole `500` body of a conditional backup that such a resource stops.
fn backup_data_integrity_body(resource_type: &str, resource_id: Option<&str>) -> Value {
    json!({
        "error": "Conditional backup aborted: the stored configuration contains a data-integrity error, so no namespace ETag was issued. Repair the identified stored resource before retrying.",
        "backup_error_details": [data_integrity_detail(resource_type, resource_id)],
        "failure_class": "data_integrity",
    })
}

/// The whole `500` body of deployment authority that such a resource stops.
fn deployment_data_integrity_body(
    resource_type: &str,
    resource_id: Option<&str>,
    durable: &str,
) -> Value {
    json!({
        "error": "Deployment authority refused: the stored configuration contains a data-integrity error. Repair the identified stored resource.",
        "deployment_error_details": [data_integrity_detail(resource_type, resource_id)],
        "failure_class": "data_integrity",
        "durable": durable,
        "live": "unconfirmed",
        "recovery_cleanup_authorized": false,
    })
}

/// The whole `500` body of a verification whose consumer cannot be decoded.
fn verification_data_integrity_body(consumer_id: &str) -> Value {
    json!({
        "error": "Consumer verification aborted: the stored consumer contains a data-integrity error. Repair it before retrying.",
        "verification_error_details": [data_integrity_detail("consumer", Some(consumer_id))],
        "failure_class": "data_integrity",
    })
}

/// Remove `stored-proxy` under an original deployment token.
async fn remove_stored_deployment(base: &str, namespace: &str, token: Option<&str>) -> Reply {
    send_ns(
        Method::DELETE,
        base,
        "/proxies/stored-proxy?conditional=true&cleanup_orphaned_upstream=false",
        &admin_token(),
        token,
        None,
        namespace,
    )
    .await
}

fn data_integrity_detail(resource_type: &str, resource_id: Option<&str>) -> Value {
    match resource_id {
        Some(id) => json!({"resource_type": resource_type, "resource_id": id}),
        None => json!({"resource_type": resource_type}),
    }
}

async fn restore_ns(base: &str, namespace: &str, if_match: Option<&str>, body: &Value) -> Reply {
    send_ns(
        Method::POST,
        base,
        "/restore?confirm=true",
        &admin_token(),
        if_match,
        Some(body),
        namespace,
    )
    .await
}

/// Write the registry record of `namespace`.
async fn register_namespace(base: &str, namespace: &str) {
    let registered = send(
        Method::POST,
        base,
        "/namespaces",
        &admin_token(),
        None,
        Some(&json!({"name": namespace})),
    )
    .await;
    assert_eq!(registered.status, 201, "{}", registered.body);
}

/// Seed one resource of every type a conditional snapshot reads.
async fn seed_every_snapshot_resource(
    db: &dyn DatabaseBackend,
    base: &str,
    namespace: &str,
) -> String {
    for (path, body) in [
        (
            "/proxies",
            json!({"id": "stored-proxy", "listen_path": "/stored",
                "backend_host": "backend.example.com", "backend_port": 8080}),
        ),
        (
            "/consumers",
            json!({"id": "stored-consumer", "username": "stored-consumer"}),
        ),
        (
            "/upstreams",
            json!({"id": "stored-upstream", "targets": [
                {"host": "backend.example.com", "port": 8080}
            ]}),
        ),
        (
            "/plugins/config",
            json!({"id": "stored-plugin", "plugin_name": "cors", "scope": "global",
                "config": {"allowed_origins": ["https://example.com"]}}),
        ),
    ] {
        let created = send_ns(
            Method::POST,
            base,
            path,
            &admin_token(),
            None,
            Some(&body),
            namespace,
        )
        .await;
        assert_eq!(created.status, 201, "seed {path}: {}", created.body);
    }
    db.create_gateway_trust_bundle(&deployment_trust_record(namespace))
        .await
        .unwrap();
    let imported = send_ns(
        Method::POST,
        base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&if_match_spec_document("spec-owned")),
        namespace,
    )
    .await;
    assert_eq!(imported.status, 201, "seed spec: {}", imported.body);
    imported.body["id"].as_str().unwrap().to_string()
}

/// Issue #8519: a stored document whose bytes are not valid BSON, here a string
/// that is not UTF-8, gets the same `500` as one that is not a valid resource.
/// The driver refuses it while it reads, so it must not look like an outage.
async fn assert_mongo_invalid_bson_is_named(db: Arc<dyn DatabaseBackend>, raw: &mongodb::Database) {
    use mongodb::bson::{RawDocumentBuf, doc};

    let namespace = format!("invalid-bson-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    register_namespace(&base, &namespace).await;
    seed_every_snapshot_resource(db.as_ref(), &base, &namespace).await;
    let opened = get_ns(&base, "/backup?conditional=true", &namespace).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let authority = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(authority.status, 200, "{}", authority.body);

    // A record that is read by its key keeps its id. One that is read with the
    // whole collection does not show which document it is.
    let consumer = "stored-consumer";
    for (table, id, value, resource_type, named) in [
        (
            "namespaces",
            namespace.as_str(),
            "created_at",
            "namespace",
            Some(namespace.as_str()),
        ),
        ("consumers", consumer, "username", "consumer", None),
    ] {
        let (namespace_key, id_key) = stored_key(table);
        let filter = doc! { namespace_key: &namespace, id_key: id };
        let documents = raw.collection::<RawDocumentBuf>(table);
        let intact = documents.find_one(filter.clone()).await.unwrap().unwrap();
        // The first byte of the field's string value: type, name, NUL, length.
        let mut bytes = intact.clone().into_bytes();
        let name = [b"\x02", value.as_bytes(), b"\0"].concat();
        let at = bytes
            .windows(name.len())
            .position(|window| window == name)
            .unwrap_or_else(|| panic!("{table} has no string {value}"));
        bytes[at + name.len() + 4] = 0xff;
        let damaged = RawDocumentBuf::from_bytes(bytes).unwrap();
        // The damaged username no longer matches a filter on the document key.
        let key = doc! { "_id": intact.get("_id").unwrap().unwrap().as_str().unwrap() };
        documents.replace_one(key.clone(), &damaged).await.unwrap();

        for if_match in [opened.etag.as_deref(), None] {
            let restored = restore_ns(&base, &namespace, if_match, &opened.body).await;
            assert_eq!(restored.status, 500, "{table}: {}", restored.body);
            assert_eq!(
                restored.body,
                restore_data_integrity_body(resource_type, named),
                "{table}"
            );
        }
        let backup = get_ns(&base, "/backup?conditional=true", &namespace).await;
        assert_eq!(backup.status, 500, "{table}: {}", backup.body);
        assert_eq!(
            backup.body,
            backup_data_integrity_body(resource_type, named),
            "{table}"
        );
        let refused = deployment_data_integrity_body(resource_type, named, "not_started");
        let snapshot = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(snapshot.status, 500, "{table}: {}", snapshot.body);
        assert_eq!(snapshot.body, refused, "{table}");
        let removal = remove_stored_deployment(&base, &namespace, authority.etag.as_deref()).await;
        assert_eq!(removal.status, 500, "{table}: {}", removal.body);
        assert_eq!(removal.body, refused, "{table}");

        let path = "/consumers/stored-consumer/verification";
        let verification = get_ns(&base, path, &namespace).await;
        if table == "consumers" {
            assert_eq!(verification.status, 500, "{table}: {}", verification.body);
            assert_eq!(verification.body, verification_data_integrity_body(id));
        } else {
            assert_eq!(verification.status, 200, "{table}: {}", verification.body);
        }

        let stored = documents.find_one(key.clone()).await.unwrap().unwrap();
        assert_eq!(stored, damaged, "{table}: nothing may be written");
        documents.replace_one(key, &intact).await.unwrap();
        let repaired = get_ns(&base, "/backup?conditional=true", &namespace).await;
        assert_eq!(repaired.etag, opened.etag, "{table}: nothing else changed");
    }
}

/// The Admin API repairs each kind of undecodable resource in band.
async fn assert_undecodable_resources_are_repaired(db: Arc<dyn DatabaseBackend>, raw: RawStore) {
    use crate::common::undecodable_repair::{self, RepairApi};

    let (base_url, _shutdown) = start_admin(admin_state(db, JWT_SECRET)).await;
    let api = RepairApi {
        base_url,
        token: admin_token(),
        namespace: format!("repair-{}", uuid::Uuid::new_v4()),
    };
    undecodable_repair::assert_undecodable_resources_are_repaired(&api, "repair", |table, id| {
        let (raw, namespace) = (&raw, api.namespace.as_str());
        async move {
            let field = match table {
                "proxies" => "hosts",
                "consumers" => "credentials",
                "upstreams" => "targets",
                _ => "scope",
            };
            let damage = raw.text(STORED_SECRET);
            raw.write(table, field, namespace, &id, &damage).await;
        }
    })
    .await;
}

/// A stored resource that cannot be decoded stops a conditional restore with the
/// `500` an unconditional restore gives, and the conditional backup before it
/// names the same resource. So do the deployment snapshot and a conditional
/// deployment mutation, and the verification of a consumer. Nothing is deleted,
/// no stored value is sent, and the namespace guard is free again: every further
/// restore here needs it.
async fn assert_undecodable_resources_are_named(db: Arc<dyn DatabaseBackend>, raw: RawStore) {
    use ferrum_edge::config::db_backend::{
        AtomicBatchGraph, ConditionalNamespaceRestore, NamespaceConfigAdmissionLeaseRef,
        SnapshotDataIntegrityError, SnapshotDigest,
    };
    use ferrum_edge::config::deployment_mutation::DeploymentPrecondition;

    let validation_http_client = ferrum_edge::plugins::PluginHttpClient::default();
    let namespace = format!("undecodable-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    register_namespace(&base, &namespace).await;
    let spec_id = seed_every_snapshot_resource(db.as_ref(), &base, &namespace).await;
    let opened = get_ns(&base, "/backup?conditional=true", &namespace).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let tag = opened.etag.as_deref();
    let expected = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    let authority = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(authority.status, 200, "{}", authority.body);
    let token = authority.etag.as_deref();
    let deployment_expected =
        SnapshotDigest::of_representation(&authority.body["evidence"]).unwrap();

    let unpaired_digest = "a".repeat(64);
    let cases = [
        ("proxies", "hosts", STORED_SECRET, "proxy", "stored-proxy"),
        (
            "consumers",
            "credentials",
            STORED_SECRET,
            "consumer",
            "stored-consumer",
        ),
        (
            "upstreams",
            "targets",
            STORED_SECRET,
            "upstream",
            "stored-upstream",
        ),
        (
            "plugin_configs",
            "scope",
            STORED_SECRET,
            "plugin_config",
            "stored-plugin",
        ),
        // The id of a trust bundle is its namespace here.
        (
            "gateway_trust_bundles",
            "bundle",
            STORED_SECRET,
            "gateway_trust_bundle",
            namespace.as_str(),
        ),
        (
            "api_specs",
            "tags",
            STORED_SECRET,
            "api_spec",
            spec_id.as_str(),
        ),
        // The row decodes, but its external-reference pair is checked apart.
        (
            "api_specs",
            "external_ref_digest",
            unpaired_digest.as_str(),
            "api_spec",
            spec_id.as_str(),
        ),
        // The registry record: the backup's `namespace_registry` section.
        (
            "namespaces",
            "created_at",
            STORED_SECRET,
            "namespace",
            namespace.as_str(),
        ),
    ];
    let refused_backups = cases.len();
    for (table, field, damage, resource_type, id) in cases {
        let case = format!("{table}.{field}");
        let intact = raw.read(table, field, &namespace, id).await;
        let damaged = raw.text(damage);
        raw.write(table, field, &namespace, id, &damaged).await;

        let conditional = restore_ns(&base, &namespace, tag, &opened.body).await;
        assert_eq!(conditional.status, 500, "{case}: {}", conditional.body);
        assert_eq!(
            conditional.body,
            restore_data_integrity_body(resource_type, Some(id)),
            "{case}"
        );
        let unconditional = restore_ns(&base, &namespace, None, &opened.body).await;
        assert_eq!(unconditional.status, 500, "{case}: {}", unconditional.body);
        assert_eq!(unconditional.body, conditional.body, "{case}");

        let backup = get_ns(&base, "/backup?conditional=true", &namespace).await;
        assert_eq!(backup.status, 500, "{case}: {}", backup.body);
        assert_eq!(
            backup.body,
            backup_data_integrity_body(resource_type, Some(id)),
            "{case}"
        );
        assert_eq!(backup.etag, None, "{case}: no tag without a snapshot");

        let refused_authority =
            deployment_data_integrity_body(resource_type, Some(id), "not_started");
        let snapshot = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(snapshot.status, 500, "{case}: {}", snapshot.body);
        assert_eq!(snapshot.body, refused_authority, "{case}");
        assert_eq!(snapshot.etag, None, "{case}: no token without a snapshot");
        let removal = remove_stored_deployment(&base, &namespace, token).await;
        assert_eq!(removal.status, 500, "{case}: {}", removal.body);
        assert_eq!(removal.body, refused_authority, "{case}");

        let path = "/consumers/stored-consumer/verification";
        let verification = get_ns(&base, path, &namespace).await;
        if table == "consumers" {
            assert_eq!(verification.status, 500, "{case}: {}", verification.body);
            assert_eq!(verification.body, verification_data_integrity_body(id));
            assert_eq!(verification.etag, None, "{case}: no tag for it either");
        } else {
            assert_eq!(verification.status, 200, "{case}: {}", verification.body);
        }

        // The replacement transaction and the deployment mutation read the
        // namespace again, before their first delete. A row can be damaged after
        // the handler's own read.
        let owner = uuid::Uuid::new_v4().to_string();
        let generation =
            acquire_namespace_config_admission_lease_after_handler(db.as_ref(), &namespace, &owner)
                .await;
        let restore = ConditionalNamespaceRestore {
            graph: AtomicBatchGraph {
                namespace: &namespace,
                consumers: &[],
                upstreams: &[],
                proxies: &[],
                plugin_configs: &[],
                admission_lease: Some(NamespaceConfigAdmissionLeaseRef {
                    owner: &owner,
                    generation,
                }),
            },
            expected,
            api_specs: &[],
            gateway_trust_bundles: Some(&[]),
            namespace_registry: None,
        };
        let restore_error = db
            .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
            .await
            .unwrap_err();
        let precondition = DeploymentPrecondition {
            namespace: &namespace,
            expected: deployment_expected,
            lease: NamespaceConfigAdmissionLeaseRef {
                owner: &owner,
                generation,
            },
            validation_http_client: &validation_http_client,
        };
        let removal_error = db
            .remove_deployment_conditionally("stored-proxy", &precondition)
            .await
            .unwrap_err();
        for (operation, error) in [("restore", restore_error), ("removal", removal_error)] {
            let named = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<SnapshotDataIntegrityError>())
                .unwrap_or_else(|| {
                    panic!("{case}: the {operation} transaction lost the identity: {error}")
                });
            assert_eq!(named.resource_type(), resource_type, "{case} {operation}");
            assert_eq!(named.resource_id(), Some(id), "{case} {operation}");
        }
        assert!(
            db.release_namespace_config_admission_lease(&namespace, &owner)
                .await
                .unwrap()
        );

        assert_eq!(
            raw.read(table, field, &namespace, id).await,
            damaged,
            "{case}: a refused restore must leave the stored value"
        );
        raw.write(table, field, &namespace, id, &intact).await;
        // The tag covers every resource and the change watermark.
        let repaired = get_ns(&base, "/backup?conditional=true", &namespace).await;
        assert_eq!(repaired.status, 200, "{case}: {}", repaired.body);
        assert_eq!(
            repaired.etag, opened.etag,
            "{case}: nothing else may have changed"
        );
        let repaired = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(repaired.etag, authority.etag, "{case}: the token is back");
    }

    let failures: Vec<_> = db
        .list_audit_events(
            &namespace,
            &ferrum_edge::admin::audit::AuditListFilter {
                action: Some("backup".to_string()),
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .filter(|event| event.outcome != "success")
        .collect();
    assert_eq!(
        failures.len(),
        refused_backups,
        "every refused backup is audited"
    );
    for event in failures {
        assert_eq!(event.outcome, "failure");
        assert_eq!(event.diff["failure_category"], "unavailable");
        assert!(!event.diff.to_string().contains(STORED_SECRET));
    }

    // With readable data the precondition decides again.
    let changed = send_ns(
        Method::POST,
        &base,
        "/consumers",
        &admin_token(),
        None,
        Some(&json!({"id": "later", "username": "later"})),
        &namespace,
    )
    .await;
    assert_eq!(changed.status, 201, "{}", changed.body);
    let stale = restore_ns(&base, &namespace, tag, &opened.body).await;
    assert_eq!(stale.status, 412, "{}", stale.body);
    let current = get_ns(&base, "/backup?conditional=true", &namespace).await;
    let restored = restore_ns(&base, &namespace, current.etag.as_deref(), &opened.body).await;
    assert_eq!(restored.status, 200, "{}", restored.body);
    assert_eq!(
        get_ns(&base, "/consumers/later", &namespace).await.status,
        404,
        "the restore replaced the namespace"
    );
}

/// A resource whose id cannot be read is reported without one.
#[tokio::test]
async fn conditional_restore_leaves_out_an_id_it_cannot_read() {
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_every_snapshot_resource(db.as_ref(), &base, "ferrum").await;
    let opened = get(&base, "/backup?conditional=true").await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    for (table, resource_type) in [
        ("upstreams", "upstream"),
        ("gateway_trust_bundles", "gateway_trust_bundle"),
        ("api_specs", "api_spec"),
    ] {
        let id: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT id FROM {table}")))
            .fetch_one(&db.pool())
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET id = x'00ff'"
        )))
        .execute(&db.pool())
        .await
        .unwrap();
        let refused = restore_ns(&base, "ferrum", opened.etag.as_deref(), &opened.body).await;
        assert_eq!(refused.status, 500, "{table}: {}", refused.body);
        assert_eq!(
            refused.body,
            restore_data_integrity_body(resource_type, None),
            "{table}"
        );
        let backup = get(&base, "/backup?conditional=true").await;
        assert_eq!(backup.status, 500, "{table}: {}", backup.body);
        assert_eq!(
            backup.body,
            backup_data_integrity_body(resource_type, None),
            "{table}"
        );
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE {table} SET id = ?")))
            .bind(id)
            .execute(&db.pool())
            .await
            .unwrap();
    }
}

/// SQLite stores text that is not valid UTF-8, and the driver then fails the
/// whole query before any row is there. That is still corrupt data, not an
/// outage, in every table of a snapshot. Only the registry record and a verified
/// consumer have an id then, because the request gives it.
#[tokio::test]
async fn a_stored_value_that_the_driver_cannot_decode_is_not_an_outage() {
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    register_namespace(&base, "registered").await;
    seed_every_snapshot_resource(db.as_ref(), &base, "registered").await;
    // One connection without foreign keys: the association columns have them.
    let mut raw = db.pool().acquire().await.unwrap();
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *raw)
        .await
        .unwrap();
    let attached = json!({"id": "attached-plugin", "plugin_name": "cors", "scope": "proxy",
        "proxy_id": "stored-proxy", "config": {"allowed_origins": ["https://example.com"]}});
    let attached = send_ns(
        Method::POST,
        &base,
        "/plugins/config",
        &admin_token(),
        None,
        Some(&attached),
        "registered",
    )
    .await;
    assert_eq!(attached.status, 201, "{}", attached.body);
    let opened = get_ns(&base, "/backup?conditional=true", "registered").await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let authority = get_ns(&base, "/deployment-snapshot", "registered").await;
    assert_eq!(authority.status, 200, "{}", authority.body);

    for (table, column, resource_type, resource_id) in [
        ("proxy_plugins", "plugin_config_id", "proxy_plugin", None),
        ("proxies", "backend_host", "proxy", None),
        ("consumers", "username", "consumer", None),
        ("plugin_configs", "plugin_name", "plugin_config", None),
        ("upstreams", "targets", "upstream", None),
        (
            "gateway_trust_bundles",
            "trust_domain",
            "gateway_trust_bundle",
            None,
        ),
        ("api_specs", "content_hash", "api_spec", None),
        ("namespaces", "created_at", "namespace", Some("registered")),
    ] {
        let scope = if table == "namespaces" {
            "name"
        } else {
            "namespace"
        };
        // Blobs, so that the damaged text itself can be put back unread.
        let change = |to: &str| {
            sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET {column} = {to} WHERE {scope} = 'registered'"
            ))
        };
        let damaged = sqlx::query(change(&format!(
            "CAST(CAST({column} AS BLOB) || x'ff' AS TEXT)"
        )))
        .execute(&mut *raw)
        .await
        .unwrap();
        assert!(damaged.rows_affected() > 0, "{table}");

        let etag = opened.etag.as_deref();
        for (case, if_match) in [("conditional", etag), ("unconditional", None)] {
            let refused = restore_ns(&base, "registered", if_match, &opened.body).await;
            assert_eq!(refused.status, 500, "{table} {case}: {}", refused.body);
            assert_eq!(
                refused.body,
                restore_data_integrity_body(resource_type, resource_id),
                "{table} {case}"
            );
        }
        let backup = get_ns(&base, "/backup?conditional=true", "registered").await;
        assert_eq!(backup.status, 500, "{table}: {}", backup.body);
        assert_eq!(
            backup.body,
            backup_data_integrity_body(resource_type, resource_id),
            "{table}"
        );
        let refused = deployment_data_integrity_body(resource_type, resource_id, "not_started");
        let snapshot = get_ns(&base, "/deployment-snapshot", "registered").await;
        assert_eq!(snapshot.status, 500, "{table}: {}", snapshot.body);
        assert_eq!(snapshot.body, refused, "{table}");
        let removal =
            remove_stored_deployment(&base, "registered", authority.etag.as_deref()).await;
        assert_eq!(removal.status, 500, "{table}: {}", removal.body);
        assert_eq!(removal.body, refused, "{table}");
        if table == "consumers" {
            let path = "/consumers/stored-consumer/verification";
            let verification = get_ns(&base, path, "registered").await;
            assert_eq!(verification.status, 500, "{}", verification.body);
            assert_eq!(
                verification.body,
                verification_data_integrity_body("stored-consumer")
            );
        }
        if table == "namespaces" {
            for path in ["/namespaces/registered", "/namespaces"] {
                let read = get_ns(&base, path, "registered").await;
                assert_eq!(read.status, 500, "{path}: {}", read.body);
                assert_eq!(
                    read.body["error"],
                    "durable namespace registry record is corrupt and cannot be served",
                    "{path}"
                );
            }
        }

        let repaired = sqlx::query(change(&format!(
            "CAST(substr(CAST({column} AS BLOB), 1, length(CAST({column} AS BLOB)) - 1) AS TEXT)"
        )))
        .execute(&mut *raw)
        .await
        .unwrap();
        assert_eq!(repaired.rows_affected(), damaged.rows_affected(), "{table}");
        let readable = get_ns(&base, "/backup?conditional=true", "registered").await;
        assert_eq!(readable.status, 200, "{table}: {}", readable.body);
        assert_eq!(readable.etag, opened.etag, "nothing was deleted: {table}");
    }
}

/// A query that fails says nothing about the stored data, so it stays the
/// retryable `503` that names no resource, on the deployment and verification
/// reads too.
#[tokio::test]
async fn conditional_restore_keeps_a_failed_query_an_outage() {
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    // One connection for every rename: SQLite checks the new name against the
    // schema that the connection last read, so another pooled connection could
    // still know `moved_away` and refuse the next rename.
    let mut renames = db.pool().acquire().await.unwrap();
    seed_every_snapshot_resource(db.as_ref(), &base, "ferrum").await;
    let opened = get(&base, "/backup?conditional=true").await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let authority = get(&base, "/deployment-snapshot").await;
    assert_eq!(authority.status, 200, "{}", authority.body);
    let outage = json!({"error": "Authoritative conditional snapshot unavailable"});
    let registry_outage = json!({
        "error": "Restore aborted: the namespace registry row could not be read. Existing config was NOT deleted.",
        "failure_class": "connectivity",
    });
    let deployment_outage = json!({
        "error": "Deployment mutation acknowledgement unavailable",
        "durable": "not_started",
        "live": "unconfirmed",
        "recovery_cleanup_authorized": false,
    });
    for table in [
        "gateway_trust_bundles",
        "api_specs",
        "namespaces",
        "consumers",
    ] {
        for (from, to) in [(table, "moved_away"), ("moved_away", table)] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {from} RENAME TO {to}"
            )))
            .execute(&mut *renames)
            .await
            .unwrap();
            let backup = get(&base, "/backup?conditional=true").await;
            let verification = get(&base, "/consumers/stored-consumer/verification").await;
            if to == table {
                assert_eq!(backup.status, 200, "{table}: {}", backup.body);
                assert_eq!(backup.etag, opened.etag, "{table}");
                assert_eq!(verification.status, 200, "{table}: {}", verification.body);
                continue;
            }
            assert_eq!(backup.status, 503, "{table}: {}", backup.body);
            assert_eq!(backup.body, outage, "{table}");
            if table == "consumers" {
                assert_eq!(verification.status, 503, "{}", verification.body);
                assert_eq!(verification.body, outage);
            }
            let snapshot = get(&base, "/deployment-snapshot").await;
            assert_eq!(snapshot.status, 503, "{table}: {}", snapshot.body);
            assert_eq!(snapshot.body, deployment_outage, "{table}");
            let token = authority.etag.as_deref();
            let removal = remove_stored_deployment(&base, "ferrum", token).await;
            assert_eq!(removal.status, 503, "{table}: {}", removal.body);
            assert_eq!(removal.body, deployment_outage, "{table}");
            let refused = restore_ns(&base, "ferrum", opened.etag.as_deref(), &opened.body).await;
            assert_eq!(refused.status, 503, "{table}: {}", refused.body);
            if table == "namespaces" {
                // The body has `namespace_registry`, so the restore reads the
                // record before the snapshot.
                assert_eq!(refused.body, registry_outage);
            } else {
                assert_eq!(refused.body, outage, "{table}");
            }
        }
    }
    let restored = restore_ns(&base, "ferrum", opened.etag.as_deref(), &opened.body).await;
    assert_eq!(restored.status, 200, "{}", restored.body);
}

/// A restore that writes the registry record reads it before the snapshot, with
/// or without `If-Match`. A record that cannot be decoded is the same `500` there,
/// and nothing is deleted. Without the section, only a conditional restore reads
/// the record.
#[tokio::test]
async fn a_restore_names_a_corrupt_registry_record_it_has_to_read() {
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    register_namespace(&base, "registered").await;
    seed_every_snapshot_resource(db.as_ref(), &base, "registered").await;
    let opened = get_ns(&base, "/backup?conditional=true", "registered").await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let etag = opened.etag.as_deref();
    let mut without_section = opened.body.clone();
    let section = without_section
        .as_object_mut()
        .unwrap()
        .remove("namespace_registry");
    assert!(section.is_some(), "{}", opened.body);

    sqlx::query("UPDATE namespaces SET created_at = 'x' || created_at WHERE name = 'registered'")
        .execute(&db.pool())
        .await
        .unwrap();
    for (case, if_match, body) in [
        ("conditional", etag, &opened.body),
        ("conditional, no section", etag, &without_section),
        ("unconditional", None, &opened.body),
    ] {
        let refused = restore_ns(&base, "registered", if_match, body).await;
        assert_eq!(refused.status, 500, "{case}: {}", refused.body);
        assert_eq!(
            refused.body,
            restore_data_integrity_body("namespace", Some("registered")),
            "{case}"
        );
    }
    let kept = get_ns(&base, "/consumers/stored-consumer", "registered").await;
    assert_eq!(kept.status, 200, "nothing was deleted: {}", kept.body);
    let overwrite = send(
        Method::PUT,
        &base,
        "/namespaces/registered",
        &admin_token(),
        None,
        Some(&json!({"name": "registered", "description": "repaired"})),
    )
    .await;
    assert_eq!(overwrite.status, 500, "{}", overwrite.body);

    // A failed read of the record is still an outage.
    sqlx::query("ALTER TABLE namespaces RENAME TO moved_away")
        .execute(&db.pool())
        .await
        .unwrap();
    let outage = restore_ns(&base, "registered", None, &opened.body).await;
    sqlx::query("ALTER TABLE moved_away RENAME TO namespaces")
        .execute(&db.pool())
        .await
        .unwrap();
    assert_eq!(outage.status, 503, "{}", outage.body);
    assert!(outage.body.get("restore_error_details").is_none());

    let restored = restore_ns(&base, "registered", None, &without_section).await;
    assert_eq!(restored.status, 200, "{}", restored.body);
}

/// The change watermark belongs to no resource: a value the store rejects names
/// nothing and stays the `503`, while the database is reachable.
#[tokio::test]
async fn a_corrupt_change_watermark_names_no_resource() {
    let dir = TempDir::new().unwrap();
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_every_snapshot_resource(db.as_ref(), &base, "ferrum").await;
    let opened = get(&base, "/backup?conditional=true").await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    sqlx::query(
        "INSERT INTO config_change_retention (namespace, retained_sequence, updated_at) \
         VALUES ('ferrum', -1, '')",
    )
    .execute(&db.pool())
    .await
    .unwrap();
    let unavailable = json!({"error": "Authoritative conditional snapshot unavailable"});
    let backup = get(&base, "/backup?conditional=true").await;
    assert_eq!(backup.status, 503, "{}", backup.body);
    assert_eq!(backup.body, unavailable);
    let refused = restore_ns(&base, "ferrum", opened.etag.as_deref(), &opened.body).await;
    assert_eq!(refused.status, 503, "{}", refused.body);
    assert_eq!(refused.body, unavailable);
    let snapshot = get(&base, "/deployment-snapshot").await;
    assert_eq!(snapshot.status, 503, "{}", snapshot.body);
    assert!(snapshot.body.get("deployment_error_details").is_none());
}

/// A resource that is damaged between the handler's own read and the one in the
/// replacement or mutation transaction is named too. The view damages the bundle
/// only for the second read: the first one is a read-only transaction.
async fn assert_postgres_names_a_resource_damaged_after_the_first_read(db: Arc<DatabaseStore>) {
    let namespace = format!("damaged-later-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    seed_every_snapshot_resource(db.as_ref(), &base, &namespace).await;
    let opened = get_ns(&base, "/backup?conditional=true", &namespace).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    for statement in [
        "ALTER TABLE gateway_trust_bundles RENAME TO intact_trust_bundles".to_string(),
        format!(
            "CREATE VIEW gateway_trust_bundles AS SELECT namespace, id, trust_domain, \
             CASE current_setting('transaction_read_only') WHEN 'on' THEN bundle \
             ELSE '{STORED_SECRET}' END AS bundle, \
             revision, updated_by, created_at, updated_at FROM intact_trust_bundles"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&db.pool())
            .await
            .unwrap();
    }
    // The backup reads the namespace exactly as the handler's first read does.
    let first_read = get_ns(&base, "/backup?conditional=true", &namespace).await;
    let refused = restore_ns(&base, &namespace, opened.etag.as_deref(), &opened.body).await;
    let authority = get_ns(&base, "/deployment-snapshot", &namespace).await;
    let removal = remove_stored_deployment(&base, &namespace, authority.etag.as_deref()).await;
    for statement in [
        "DROP VIEW gateway_trust_bundles",
        "ALTER TABLE intact_trust_bundles RENAME TO gateway_trust_bundles",
    ] {
        sqlx::query(statement).execute(&db.pool()).await.unwrap();
    }
    assert_eq!(first_read.status, 200, "{}", first_read.body);
    assert_eq!(first_read.etag, opened.etag);
    assert_eq!(refused.status, 500, "{}", refused.body);
    assert_eq!(
        refused.body,
        restore_data_integrity_body("gateway_trust_bundle", Some(&namespace))
    );
    assert_eq!(authority.status, 200, "{}", authority.body);
    assert_eq!(removal.status, 500, "{}", removal.body);
    assert_eq!(
        removal.body,
        deployment_data_integrity_body("gateway_trust_bundle", Some(&namespace), "not_committed")
    );
    let after = get_ns(&base, "/backup?conditional=true", &namespace).await;
    assert_eq!(after.etag, opened.etag, "the transaction was rolled back");
    let restored = restore_ns(&base, &namespace, opened.etag.as_deref(), &opened.body).await;
    assert_eq!(restored.status, 200, "{}", restored.body);
}

#[tokio::test]
async fn sqlite_conditional_restore_checks_state_and_lease_inside_the_transaction() {
    let dir = TempDir::new().unwrap();
    let (db, url) = make_store_with_url(&dir).await;
    assert_transaction_precondition(db.as_ref()).await;
    assert_batch_proxy_scoped_plugin_association_parity(db.as_ref()).await;
    assert_batch_admission_sees_implied_proxy_associations(db.as_ref()).await;
    assert_conditional_restore_checks_plugin_attachments(db.as_ref()).await;
    assert_undecodable_resources_are_named(db.clone(), RawStore::Sql(db.clone())).await;
    assert_undecodable_resources_are_repaired(db.clone(), RawStore::Sql(db.clone())).await;
    assert_sql_deployment_raw_preservation(db.clone(), "sqlite", &url).await;
    assert_deployment_mutation_contract(db.clone()).await;
    assert_deployment_cancellation_and_live_ack(db.clone()).await;
    assert_deployment_concurrent_writer_fences(db.clone()).await;
    let pool = db.pool();
    assert_restore_renewal_and_fencing(db.clone(), move |namespace, ttl| {
        let pool = pool.clone();
        async move {
            let result = sqlx::query(
                "UPDATE config_admission_locks SET expires_at = \
                 CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) + ? \
                 WHERE namespace = ?",
            )
            .bind(ttl)
            .bind(namespace)
            .execute(&pool)
            .await
            .unwrap();
            assert_eq!(result.rows_affected(), 1);
        }
    })
    .await;
    db.pool().close().await;
}

/// Healthy keepers must extend live leases, including after a wait beyond the
/// original server expiry. A refused renewal, even with unchanged ownership,
/// invalidates the guard; only a fresh writer may take over and revalidate.
async fn assert_live_keeper_renewal_and_loss<F, Fut>(db: Arc<dyn DatabaseBackend>, set_expiry: &F)
where
    F: Fn(String, i64) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use ferrum_edge::_test_support::{
        TestNamespaceConfigAdmissionCompletion, lock_namespace_config_admission_db_for_test,
        lock_namespace_config_admission_for_test,
    };
    use std::time::Duration;

    let namespace = format!("live-keeper-{}", uuid::Uuid::new_v4());
    assert!(
        !db.renew_namespace_config_admission_lease(&namespace, "absent-owner")
            .await
            .unwrap(),
        "renewal must never insert an absent lease"
    );
    let guard = lock_namespace_config_admission_db_for_test(db.clone(), &namespace)
        .await
        .unwrap();
    let owner = guard.lease_ref().owner.to_string();
    let generation = guard.lease_ref().generation;
    set_expiry(namespace.clone(), 5_000).await;
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
    // Real datastore time passes: the original five-second deadline is now
    // gone. No direct test renewal may mask a broken production keeper.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let competitor = uuid::Uuid::new_v4().to_string();
    assert!(
        db.try_acquire_namespace_config_admission_lease(&namespace, &competitor)
            .await
            .unwrap()
            .is_none(),
        "a healthy long-wait guard must keep exclusive ownership"
    );
    assert!(matches!(
        guard
            .run_to_completion_while_held(std::future::ready(()))
            .await,
        Ok(TestNamespaceConfigAdmissionCompletion::Held(()))
    ));

    // Refusal is definitive loss even before any other owner has appeared.
    set_expiry(namespace.clone(), -1).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if guard
                .run_to_completion_while_held(std::future::ready(()))
                .await
                .is_err()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the production keeper must invalidate a refused renewal");
    assert!(
        !db.renew_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap(),
        "an expired same-owner row is not renewable"
    );
    let next_generation = db
        .try_acquire_namespace_config_admission_lease(&namespace, &competitor)
        .await
        .unwrap()
        .expect("a new writer takes the expired row");
    assert_eq!(next_generation, generation + 1);
    assert!(
        !db.renew_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap()
    );
    drop(guard);
    let local = tokio::time::timeout(
        Duration::from_secs(15),
        lock_namespace_config_admission_for_test(&namespace),
    )
    .await
    .expect("old-owner cleanup releases the local shard");
    assert!(
        db.try_acquire_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap()
            .is_none(),
        "old-owner cleanup must not release the successor's live lease"
    );
    db.release_namespace_config_admission_lease(&namespace, &competitor)
        .await
        .unwrap();
    drop(local);
}

/// Exercise the real keeper handoff, a transaction spanning its 30-second
/// renewal interval and the original datastore expiry, and competing owners.
async fn assert_restore_renewal_and_fencing<F, Fut>(db: Arc<dyn DatabaseBackend>, set_expiry: F)
where
    F: Fn(String, i64) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use ferrum_edge::config::batch_atomicity::{
        ConditionalRestoreTestPause, set_conditional_restore_pause,
    };
    use ferrum_edge::config::db_backend::{
        AtomicBatchGraph, BatchConfigWriteMode, ConditionalNamespaceRestore,
        NamespaceConfigAdmissionLeaseRef, is_batch_admission_lease_lost,
    };
    use ferrum_edge::config::types::Consumer;
    use std::time::Duration;

    assert_live_keeper_renewal_and_loss(db.clone(), &set_expiry).await;

    let namespace = format!("renewed-{}", uuid::Uuid::new_v4());
    let consumer: Consumer = serde_json::from_value(json!({
        "namespace": namespace, "id": "original", "username": "original"
    }))
    .unwrap();
    db.create_consumer(&consumer).await.unwrap();
    let expected = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    let mut guard = ferrum_edge::_test_support::lock_namespace_config_admission_db_for_test(
        db.clone(),
        &namespace,
    )
    .await
    .unwrap();
    guard.hand_off_to_restore_transaction().await.unwrap();
    // This deliberately shortened datastore TTL must expire during the import.
    // It is valid at entry; the transaction pin, rather than a stale expiry or
    // an external keeper update, must then prevent takeover until commit.
    set_expiry(namespace.clone(), 5_000).await;
    let pause = Arc::new(ConditionalRestoreTestPause::default());
    set_conditional_restore_pause(&namespace, Some(pause.clone()));
    let restore = ConditionalNamespaceRestore {
        graph: AtomicBatchGraph {
            namespace: &namespace,
            consumers: &[],
            upstreams: &[],
            proxies: &[],
            plugin_configs: &[],
            admission_lease: Some(guard.lease_ref()),
        },
        expected,
        api_specs: &[],
        gateway_trust_bundles: None,
        namespace_registry: None,
    };
    let competitor = uuid::Uuid::new_v4().to_string();
    let observer = async {
        tokio::time::timeout(Duration::from_secs(15), pause.entered.notified())
            .await
            .expect("restore reached its pinned transaction snapshot");
        tokio::time::sleep(Duration::from_secs(35)).await;
        // SQL blocks on the row pin; Mongo rejects a conflicting write. Neither
        // backend may grant a new generation despite the elapsed original TTL.
        let attempt = tokio::time::timeout(
            Duration::from_millis(250),
            db.try_acquire_namespace_config_admission_lease(&namespace, &competitor),
        )
        .await;
        if let Ok(Ok(generation)) = attempt {
            assert!(generation.is_none(), "takeover succeeded during restore");
        }
        pause.resume.notify_one();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(
            db.restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission),
            observer,
        )
    })
    .await
    .expect("renewed restore settled");
    set_conditional_restore_pause(&namespace, None);
    result.expect("restore spanning renewal and expiry commits under its transaction pin");
    assert!(
        db.get_consumer(&namespace, "original")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.try_acquire_namespace_config_admission_lease(&namespace, &competitor)
            .await
            .unwrap()
            .is_none(),
        "commit renewed the pinned lease before releasing its transaction fence"
    );

    // An already expired lease must never acquire a transaction pin, including
    // when nobody has taken over yet. The unchanged namespace must survive.
    db.create_consumer(&consumer).await.unwrap();
    let current = db
        .load_conditional_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .digest()
        .unwrap();
    let mut restore = restore;
    restore.expected = current;
    set_expiry(namespace.clone(), -1).await;
    let error = db
        .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap_err();
    assert!(is_batch_admission_lease_lost(&error), "{error}");
    assert_eq!(
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .digest()
            .unwrap(),
        current
    );
    let generation = db
        .try_acquire_namespace_config_admission_lease(&namespace, &competitor)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(generation, guard.lease_ref().generation);
    let error = db
        .restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap_err();
    assert!(is_batch_admission_lease_lost(&error), "{error}");
    assert_eq!(
        db.load_conditional_namespace_snapshot(&namespace)
            .await
            .unwrap()
            .digest()
            .unwrap(),
        current
    );
    // Restore succeeds only with the new live owner's exact generation.
    restore.graph.admission_lease = Some(NamespaceConfigAdmissionLeaseRef {
        owner: &competitor,
        generation,
    });
    db.restore_namespace_conditionally(&restore, &BatchConfigWriteMode::Admission)
        .await
        .unwrap();
    db.release_namespace_config_admission_lease(&namespace, &competitor)
        .await
        .unwrap();
    drop(guard);
    let local = tokio::time::timeout(
        Duration::from_secs(15),
        ferrum_edge::_test_support::lock_namespace_config_admission_for_test(&namespace),
    )
    .await
    .expect("restore cleanup completes before fixture pool closure");
    drop(local);
}

/// A row lock held without a server timeout blocks both renewal and release.
/// Cleanup must free the process-local shard within its 30-second budget even
/// while that server-side barrier remains held indefinitely.
async fn assert_postgres_stalled_cleanup_is_bounded(db: Arc<DatabaseStore>) {
    use ferrum_edge::_test_support::{
        lock_namespace_config_admission_db_for_test, lock_namespace_config_admission_for_test,
    };
    use std::time::Duration;

    let namespace = format!("stalled-{}", uuid::Uuid::new_v4());
    let guard = lock_namespace_config_admission_db_for_test(db.clone(), &namespace)
        .await
        .unwrap();
    let owner = guard.lease_ref().owner.to_string();
    let generation = guard.lease_ref().generation;
    let pool = db.pool();
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL statement_timeout = 0")
        .execute(&mut *barrier)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM config_admission_locks WHERE namespace = $1 FOR UPDATE")
        .bind(&namespace)
        .execute(&mut *barrier)
        .await
        .unwrap();

    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' \
                 AND query LIKE 'UPDATE config_admission_locks SET expires_at = %'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the production renewal reached the permanently held row lock");
    drop(guard);
    // Poll the detached cleanup once so its whole-cleanup deadline is armed.
    tokio::task::yield_now().await;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            lock_namespace_config_admission_for_test(&namespace),
        )
        .await
        .is_err(),
        "the test must reach cleanup while it still owns the local shard"
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let local = tokio::time::timeout(
        Duration::from_secs(2),
        lock_namespace_config_admission_for_test(&namespace),
    )
    .await
    .expect("stalled database I/O cannot retain the local shard past cleanup's budget");

    // The server barrier is still held when the local lock is proved free.
    // Expire the old row before allowing any queued commands to execute; none
    // may revive it, regardless of SQL driver's cancellation semantics.
    sqlx::query("UPDATE config_admission_locks SET expires_at = 0 WHERE namespace = $1")
        .bind(&namespace)
        .execute(&mut *barrier)
        .await
        .unwrap();
    barrier.commit().await.unwrap();
    drop(local);
    let next = tokio::time::timeout(
        Duration::from_secs(15),
        lock_namespace_config_admission_db_for_test(db.clone(), &namespace),
    )
    .await
    .expect("another writer can proceed after the stalled operation is unblocked")
    .unwrap();
    assert_eq!(next.lease_ref().generation, generation + 1);
    assert_ne!(next.lease_ref().owner, owner);
    assert!(
        !db.renew_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap(),
        "the cancelled owner remains fenced after takeover"
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT expires_at - CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT) \
         FROM config_admission_locks WHERE namespace = $1",
    )
    .bind(&namespace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        remaining > 115_000,
        "the production TTL must remain 120 seconds"
    );
    drop(next);
}

async fn assert_sql_restore_renewal(db: Arc<DatabaseStore>) {
    let pool = db.pool();
    let sql = match db.db_type_str() {
        "postgres" => {
            "UPDATE config_admission_locks SET expires_at = \
             CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT) + $2 \
             WHERE namespace = $1"
        }
        "mysql" => {
            "UPDATE config_admission_locks SET expires_at = \
             CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS SIGNED) + ? \
             WHERE namespace = ?"
        }
        _ => panic!("live SQL restore regression requires PostgreSQL or MySQL"),
    };
    let mysql = db.db_type_str() == "mysql";
    assert_restore_renewal_and_fencing(db, move |namespace, ttl| {
        let pool = pool.clone();
        async move {
            let query = sqlx::query(sql);
            let query = if mysql {
                query.bind(ttl).bind(namespace)
            } else {
                query.bind(namespace).bind(ttl)
            };
            assert_eq!(query.execute(&pool).await.unwrap().rows_affected(), 1);
        }
    })
    .await;
}

/// The HTTP path must hand off its automatically running production keeper,
/// rather than merely relying on direct store callers to suppress renewal.
async fn assert_http_restore_spans_keeper_renewal(db: Arc<dyn DatabaseBackend>) {
    use ferrum_edge::config::batch_atomicity::{
        ConditionalRestoreTestPause, set_conditional_restore_pause,
    };
    use ferrum_edge::config::types::Consumer;
    use std::time::Duration;

    let namespace = format!("http-renewed-{}", uuid::Uuid::new_v4());
    let consumer: Consumer = serde_json::from_value(json!({
        "namespace": namespace, "id": "original", "username": "original"
    }))
    .unwrap();
    db.create_consumer(&consumer).await.unwrap();
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let opened = get_ns(&base, "/backup?conditional=true", &namespace).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let pause = Arc::new(ConditionalRestoreTestPause::default());
    set_conditional_restore_pause(&namespace, Some(pause.clone()));
    let bearer = admin_token();
    let writer = send_ns(
        Method::POST,
        &base,
        "/restore?confirm=true",
        &bearer,
        opened.etag.as_deref(),
        Some(&opened.body),
        &namespace,
    );
    let observer = async {
        tokio::time::timeout(Duration::from_secs(15), pause.entered.notified())
            .await
            .expect("HTTP restore entered its fenced transaction");
        tokio::time::sleep(Duration::from_secs(35)).await;
        pause.resume.notify_one();
    };
    let (restored, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(writer, observer)
    })
    .await
    .expect("HTTP restore spanning keeper renewal settled");
    set_conditional_restore_pause(&namespace, None);
    assert_eq!(restored.status, 200, "{}", restored.body);
    let verified = get_ns(&base, "/consumers/original/verification", &namespace).await;
    assert_eq!(verified.status, 200, "{}", verified.body);
    let mut expected = opened.body["consumers"][0].clone();
    assert_ne!(verified.body["updated_at"], expected["updated_at"]);
    expected["updated_at"] = verified.body["updated_at"].clone();
    assert_eq!(verified.body, expected);
}

/// A wire fault around the production Mongo driver and a real replica-set
/// primary. The hosted fixture does not enable server failpoints, so hold an
/// actual submitted OP_MSG on its already-connected upstream socket, sever
/// the driver's socket, and execute that exact command after cleanup/takeover.
/// Direct connection prevents discovery from bypassing the proxy; retries and
/// compression are disabled so the fault has one unambiguous wire command.
struct MongoLeaseWireFault {
    namespace: String,
    mode: std::sync::atomic::AtomicU8,
    acquisitions: std::sync::atomic::AtomicU32,
    renewal_entered: tokio::sync::Notify,
    release_entered: tokio::sync::Notify,
    disconnected: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    replayed: tokio::sync::Notify,
    response: tokio::sync::Mutex<Option<mongodb::bson::Document>>,
}

impl MongoLeaseWireFault {
    fn new(namespace: String) -> Self {
        Self {
            namespace,
            mode: std::sync::atomic::AtomicU8::new(0),
            acquisitions: std::sync::atomic::AtomicU32::new(0),
            renewal_entered: tokio::sync::Notify::new(),
            release_entered: tokio::sync::Notify::new(),
            disconnected: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            replayed: tokio::sync::Notify::new(),
            response: tokio::sync::Mutex::new(None),
        }
    }
}

struct MongoLeaseWireProxy {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MongoLeaseWireProxy {
    fn drop(&mut self) {
        // The accept task owns a JoinSet: aborting it also drops/aborts every
        // fixture connection, including deliberately permanent stalls.
        self.task.abort();
    }
}

async fn read_mongo_wire_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut length = [0_u8; 4];
    reader.read_exact(&mut length).await?;
    let length = i32::from_le_bytes(length);
    assert!(
        (16..=8_388_608).contains(&length),
        "invalid fixture frame size"
    );
    let mut frame = vec![0_u8; length as usize];
    frame[..4].copy_from_slice(&length.to_le_bytes());
    reader.read_exact(&mut frame[4..]).await?;
    Ok(frame)
}

fn mongo_wire_command(frame: &[u8]) -> Option<mongodb::bson::Document> {
    let opcode = i32::from_le_bytes(frame[12..16].try_into().unwrap());
    if opcode != 2013 {
        // The driver's initial OP_QUERY hello is forwarded unchanged.
        return None;
    }
    assert_eq!(frame[20], 0, "fixture expects an OP_MSG body section");
    let length = i32::from_le_bytes(frame[21..25].try_into().unwrap()) as usize;
    // The production driver puts update's `updates` array in the body (kind
    // zero), and this fixture does not negotiate wire compression.
    Some(mongodb::bson::from_slice(&frame[21..21 + length]).unwrap())
}

async fn serve_mongo_lease_wire_connection(
    client: tokio::net::TcpStream,
    upstream: &str,
    fault: Arc<MongoLeaseWireFault>,
) -> std::io::Result<()> {
    use mongodb::bson::Bson;
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncWriteExt;

    let server = tokio::net::TcpStream::connect(upstream).await?;
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let mut requests = Box::pin(async {
        loop {
            let frame = read_mongo_wire_frame(&mut client_read).await?;
            if let Some(command) = mongo_wire_command(&frame) {
                if command.get_str("findAndModify").ok() == Some("config_admission_locks") {
                    let query = command.get_document("query").unwrap();
                    if query.get_str("_id").ok() == Some(fault.namespace.as_str()) {
                        fault.acquisitions.fetch_add(1, Ordering::SeqCst);
                    }
                }
                if command.get_str("update").ok() == Some("config_admission_locks") {
                    let update = command.get_array("updates").unwrap()[0]
                        .as_document()
                        .unwrap();
                    let query = update.get_document("q").unwrap();
                    if query.get_str("_id").ok() == Some(fault.namespace.as_str()) {
                        let releasing = update
                            .get_document("u")
                            .ok()
                            .and_then(|u| u.get_document("$set").ok())
                            .and_then(|set| set.get_datetime("expires_at").ok())
                            .is_some_and(|expiry| expiry.timestamp_millis() == 0);
                        let mode = fault.mode.load(Ordering::SeqCst);
                        if mode == 1 {
                            if releasing {
                                fault.release_entered.notify_one();
                            } else {
                                fault.renewal_entered.notify_one();
                            }
                            std::future::pending::<()>().await;
                        }
                        if !releasing
                            && fault
                                .mode
                                .compare_exchange(2, 0, Ordering::SeqCst, Ordering::SeqCst)
                                .is_ok()
                        {
                            assert!(matches!(update.get("u"), Some(Bson::Array(_))));
                            fault.renewal_entered.notify_one();
                            return Ok::<_, std::io::Error>(frame);
                        }
                    }
                }
            }
            server_write.write_all(&frame).await?;
        }
    });
    let delayed = tokio::select! {
        result = &mut requests => result?,
        result = tokio::io::copy(&mut server_read, &mut client_write) => {
            result?;
            return Ok(());
        }
    };
    drop(requests);
    // A real disconnect, not a fabricated backend return value. Keep both
    // upstream halves alive so the submitted command can still reach Mongo.
    drop(client_read);
    drop(client_write);
    fault.disconnected.notify_one();
    fault.resume.notified().await;
    server_write.write_all(&delayed).await?;
    let response = read_mongo_wire_frame(&mut server_read).await?;
    *fault.response.lock().await = mongo_wire_command(&response);
    fault.replayed.notify_one();
    Ok(())
}

async fn start_mongo_lease_wire_proxy(
    url: &str,
    fault: Arc<MongoLeaseWireFault>,
) -> MongoLeaseWireProxy {
    let options = mongodb::options::ClientOptions::parse(url).await.unwrap();
    assert!(
        options.tls.is_none(),
        "wire fault requires the plaintext hosted fixture"
    );
    let upstream = options.hosts.first().unwrap().to_string();
    let replica_set = options.repl_set_name.as_deref().unwrap();
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!(
        "mongodb://{address}/?replicaSet={replica_set}&directConnection=true&retryWrites=false"
    );
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (client, _) = accepted.unwrap();
                    let upstream = upstream.clone();
                    let fault = fault.clone();
                    connections.spawn(async move {
                        serve_mongo_lease_wire_connection(client, &upstream, fault).await
                    });
                }
                joined = connections.join_next(), if !connections.is_empty() => {
                    // Driver pool/monitor shutdown may close a socket mid-frame.
                    // A task panic is still a fixture failure; target command
                    // errors are caught by the positive replay barrier below.
                    let _ = joined.unwrap().unwrap();
                }
            }
        }
    });
    MongoLeaseWireProxy { url, task }
}

async fn assert_mongo_cancelled_renewals_cannot_revive(url: &str) {
    use ferrum_edge::_test_support::{
        lock_namespace_config_admission_db_for_test, lock_namespace_config_admission_for_test,
    };
    use mongodb::bson::{Bson, Document, doc};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    for (permanently_stalled, after_takeover) in [(true, false), (false, false), (false, true)] {
        let namespace = format!("wire-cancelled-{}", uuid::Uuid::new_v4());
        let fault = Arc::new(MongoLeaseWireFault::new(namespace.clone()));
        let proxy = start_mongo_lease_wire_proxy(url, fault.clone()).await;
        let database = format!("wire_{}", uuid::Uuid::new_v4().simple());
        let db = ferrum_edge::config::mongo_store::MongoStore::connect(
            &proxy.url,
            &database,
            None,
            None,
            None,
            Some(5),
            Some(5),
            false,
            None,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let db = Arc::new(db);
        let raw = mongodb::Client::with_uri_str(url)
            .await
            .unwrap()
            .database(&database);
        let locks = raw.collection::<Document>("config_admission_locks");
        let mut guard = lock_namespace_config_admission_db_for_test(db.clone(), &namespace)
            .await
            .unwrap();
        let owner = guard.lease_ref().owner.to_string();
        let generation = guard.lease_ref().generation;
        assert_eq!(fault.acquisitions.load(Ordering::SeqCst), 1);
        if permanently_stalled {
            fault.mode.store(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(30)).await;
            tokio::time::resume();
            tokio::time::timeout(Duration::from_secs(15), fault.renewal_entered.notified())
                .await
                .expect("production keeper submitted the permanently stalled renewal");
            drop(guard);
            tokio::time::timeout(Duration::from_secs(15), fault.release_entered.notified())
                .await
                .expect("cleanup submitted the permanently stalled release");
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            tokio::time::resume();
            let local = tokio::time::timeout(
                Duration::from_secs(2),
                lock_namespace_config_admission_for_test(&namespace),
            )
            .await
            .expect("Mongo stalls cannot hold the local shard beyond cleanup's bound");
            assert_eq!(fault.acquisitions.load(Ordering::SeqCst), 1);
            drop(local);
            // Neither deliberately stalled command is resumed. Fixture Drop
            // cancels its connections; production cleanup is already finished.
            continue;
        }

        // Stop the ordinary keeper, then submit its exact production store
        // renewal to observe an actual driver transport error before cleanup.
        // The server-side command must remain possible after that result.
        guard.hand_off_to_restore_transaction().await.unwrap();
        fault.mode.store(2, Ordering::SeqCst);
        let renew_db = db.clone();
        let renew_namespace = namespace.clone();
        let renew_owner = owner.clone();
        let renewal = tokio::spawn(async move {
            renew_db
                .renew_namespace_config_admission_lease(&renew_namespace, &renew_owner)
                .await
        });
        tokio::time::timeout(Duration::from_secs(15), fault.disconnected.notified())
            .await
            .expect("wire proxy severed the actual Mongo driver connection");
        let result = tokio::time::timeout(Duration::from_secs(5), renewal)
            .await
            .expect("disconnected driver future returned before cleanup")
            .unwrap();
        assert!(
            result.is_err(),
            "a real driver transport error must be observed"
        );
        drop(guard);
        let local = tokio::time::timeout(
            Duration::from_secs(15),
            lock_namespace_config_admission_for_test(&namespace),
        )
        .await
        .expect("cleanup finished before the delayed command is resumed");
        let released = locks
            .find_one(doc! { "_id": &namespace })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(released.get_str("owner").unwrap(), owner);
        assert_eq!(
            released
                .get_datetime("expires_at")
                .unwrap()
                .timestamp_millis(),
            0
        );
        drop(local);
        if after_takeover {
            let next = lock_namespace_config_admission_db_for_test(db.clone(), &namespace)
                .await
                .unwrap();
            assert_eq!(next.lease_ref().generation, generation + 1);
            drop(next);
        }
        let local = tokio::time::timeout(
            Duration::from_secs(15),
            lock_namespace_config_admission_for_test(&namespace),
        )
        .await
        .expect("all cleanup completes before the replay");
        let before = locks
            .find_one(doc! { "_id": &namespace })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            before
                .get_datetime("expires_at")
                .unwrap()
                .timestamp_millis(),
            0
        );
        let expected_generation = if after_takeover {
            generation + 1
        } else {
            generation
        };
        let expected_acquisitions = if after_takeover { 2 } else { 1 };
        assert_eq!(
            fault.acquisitions.load(Ordering::SeqCst),
            expected_acquisitions
        );
        fault.resume.notify_one();
        tokio::time::timeout(Duration::from_secs(15), fault.replayed.notified())
            .await
            .expect("the exact delayed wire command executed on the real replica-set primary");
        let response = fault.response.lock().await.take().unwrap();
        assert_eq!(response.get("n"), Some(&Bson::Int32(0)), "{response:?}");
        assert_eq!(
            locks
                .find_one(doc! { "_id": &namespace })
                .await
                .unwrap()
                .unwrap(),
            before,
            "a disconnected owner's command cannot revive a released lease"
        );
        drop(local);
        let final_guard = lock_namespace_config_admission_db_for_test(db.clone(), &namespace)
            .await
            .unwrap();
        assert_eq!(final_guard.lease_ref().generation, expected_generation + 1);
        assert!(
            db.try_acquire_namespace_config_admission_lease(&namespace, &owner)
                .await
                .unwrap()
                .is_none(),
            "takeover remains exclusive after the delayed command"
        );
        drop(final_guard);
        let local = tokio::time::timeout(
            Duration::from_secs(15),
            lock_namespace_config_admission_for_test(&namespace),
        )
        .await
        .expect("final writer cleanup finishes before the proxy is stopped");
        drop(local);
    }
}

async fn assert_mongo_legacy_consumer_tags(db: Arc<dyn DatabaseBackend>, raw: &mongodb::Database) {
    use ferrum_edge::config::types::Consumer;
    use mongodb::bson::{Document, doc};

    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let consumers = raw.collection::<Document>("consumers");
    for custom_id in ["", " \t "] {
        let namespace = format!("legacy-{}", uuid::Uuid::new_v4());
        let consumer: Consumer = serde_json::from_value(json!({
            "namespace": namespace,
            "id": "legacy",
            "username": "legacy",
            "custom_id": custom_id,
            "credentials": {"mtls_auth": [{"identity": " legacy.example.com \t"}]},
        }))
        .unwrap();
        // Insert an actual historical BSON row, bypassing current admission
        // normalization and identity-index preparation deliberately.
        let mut row = mongodb::bson::to_document(&consumer).unwrap();
        row.insert("_id", format!("{namespace}:legacy"));
        consumers.insert_one(row).await.unwrap();
        let backup = get_ns(&base, "/backup?conditional=true", &namespace).await;
        assert_eq!(backup.status, 200, "{}", backup.body);
        assert_eq!(
            backup.body["version"],
            ferrum_edge::config::types::CURRENT_CONFIG_VERSION
        );
        let verified = get_ns(&base, "/consumers/legacy/verification", &namespace).await;
        assert_eq!(verified.status, 200, "{}", verified.body);
        assert_eq!(verified.body, serde_json::to_value(&consumer).unwrap());
        assert_eq!(backup.body["consumers"][0], verified.body);
        let tag = backup.body["conditional"]["row_etags"]["consumers"]["legacy"]
            .as_str()
            .unwrap();
        assert_eq!(verified.etag.as_deref(), Some(tag));
        let ordinary = get_ns(&base, "/consumers/legacy", &namespace).await;
        assert_eq!(ordinary.etag.as_deref(), Some(tag));
        let accepted = send_ns(
            Method::PUT,
            &base,
            "/consumers/legacy",
            &admin_token(),
            Some(tag),
            Some(&backup.body["consumers"][0]),
            &namespace,
        )
        .await;
        assert_eq!(accepted.status, 200, "unchanged row: {}", accepted.body);
        let current = get_ns(&base, "/backup?conditional=true", &namespace).await;
        let tag = current.body["conditional"]["row_etags"]["consumers"]["legacy"]
            .as_str()
            .unwrap();
        // An out-of-band credential change must invalidate the row tag even
        // without a config-change event or timestamp update.
        consumers
            .update_one(
                doc! { "_id": format!("{namespace}:legacy") },
                doc! { "$set": {
                    "credentials.mtls_auth.0.identity": "changed.example.com",
                } },
            )
            .await
            .unwrap();
        let stale = send_ns(
            Method::PUT,
            &base,
            "/consumers/legacy",
            &admin_token(),
            Some(tag),
            Some(&current.body["consumers"][0]),
            &namespace,
        )
        .await;
        assert_eq!(stale.status, 412, "changed credential: {}", stale.body);
        assert_eq!(
            get_ns(&base, "/consumers/legacy/verification", &namespace)
                .await
                .body["credentials"]["mtls_auth"][0]["identity"],
            "changed.example.com"
        );
    }
}

/// Issue #7718: standalone MongoDB cannot serve deployment snapshots and
/// answers `501`. A snapshot read never opens a mutation transaction, so the
/// acknowledgement must say `durable: not_started`, not `not_committed`. The
/// refusal precedes any I/O, so an unconnected standalone store exercises the
/// real handler path.
#[tokio::test]
async fn standalone_mongo_deployment_snapshot_refusal_reports_not_started() {
    let store = ferrum_edge::_test_support::mongo_store_new_unconnected_for_test(vec![]).unwrap();
    let (base, _shutdown) = start_admin(admin_state(Arc::new(store), JWT_SECRET)).await;

    let refused = get(&base, "/deployment-snapshot").await;
    assert_eq!(refused.status, 501, "standalone snapshot: {}", refused.body);
    assert_eq!(
        refused.body,
        json!({
            "error": "Deployment authority or dependency graph is unsupported",
            "durable": "not_started",
            "live": "unconfirmed",
            "recovery_cleanup_authorized": false,
        })
    );
}

#[tokio::test]
#[ignore = "Requires a MongoDB replica set supplied by MONGO_URL"]
async fn mongo_replica_set_conditional_restore_checks_state_and_lease_in_transaction() {
    let url = std::env::var("MONGO_URL").expect("MONGO_URL with replicaSet is required");
    assert_mongo_cancelled_renewals_cannot_revive(&url).await;
    let database = format!("conditional_{}", uuid::Uuid::new_v4().simple());
    let db = ferrum_edge::config::mongo_store::MongoStore::connect(
        &url,
        &database,
        None,
        None,
        None,
        Some(5),
        Some(5),
        false,
        None,
        None,
        None,
        false,
    )
    .await
    .unwrap();
    db.run_migrations().await.unwrap();
    assert_transaction_precondition(&db).await;
    assert_batch_proxy_scoped_plugin_association_parity(&db).await;
    assert_batch_admission_sees_implied_proxy_associations(&db).await;
    assert_conditional_restore_checks_plugin_attachments(&db).await;
    let db = Arc::new(db);
    crate::integration::admin_plugin_graph_scope_tests::assert_policy_neighborhood_matches_restricted_graph(
        db.as_ref(),
    )
    .await;
    assert_deployment_mutation_contract(db.clone()).await;
    assert_deployment_cancellation_and_live_ack(db.clone()).await;
    assert_deployment_concurrent_writer_fences(db.clone()).await;
    assert_mongo_rollback_replays_the_raw_snapshot(db.as_ref()).await;
    let raw = mongodb::Client::with_uri_str(&url)
        .await
        .unwrap()
        .database(&database);
    assert_undecodable_resources_are_named(db.clone(), RawStore::Mongo(raw.clone())).await;
    assert_undecodable_resources_are_repaired(db.clone(), RawStore::Mongo(raw.clone())).await;
    assert_mongo_invalid_bson_is_named(db.clone(), &raw).await;
    let consumers_raw = raw.collection::<mongodb::bson::Document>("consumers");
    crate::integration::consumer_delta_quarantine_tests::assert_consumer_delta_quarantine_contract(
        db.as_ref(),
        |namespace, id, secret| {
            let consumers_raw = consumers_raw.clone();
            async move {
                let result = consumers_raw
                    .update_one(
                        mongodb::bson::doc! { "_id": format!("{namespace}:{id}") },
                        mongodb::bson::doc! {
                            "$set": { "credentials.hmac_auth": [{ "secret": secret }] },
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(result.matched_count, 1);
            }
        },
    )
    .await;
    assert_mongo_orphaned_spec_refused(db.clone(), &raw).await;
    assert_mongo_deployment_raw_preservation(db.clone(), &raw).await;
    assert_mongo_bulk_change_records(db.as_ref(), &raw).await;
    assert_tls_record_conditional_writes(db.clone()).await;
    let locks = raw.collection::<mongodb::bson::Document>("config_admission_locks");
    assert_restore_renewal_and_fencing(db.clone(), move |namespace, ttl| {
        let locks = locks.clone();
        async move {
            let result = locks
                .update_one(
                    mongodb::bson::doc! { "_id": namespace },
                    vec![mongodb::bson::doc! {
                        "$set": { "expires_at": { "$add": [ "$$NOW", ttl ] } },
                    }],
                )
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    })
    .await;
    assert_http_restore_spans_keeper_renewal(db.clone()).await;
    assert_orphan_upstream_cleanup_is_namespace_scoped(db.as_ref()).await;
    assert_mongo_legacy_consumer_tags(db, &raw).await;
}

/// Issue #7193: upstream ids are unique only per namespace, so the
/// "is this upstream still referenced" check in both orphan-cleanup paths
/// must count proxies in the deleting namespace only. A proxy in another
/// namespace that references the same bare upstream id must not keep the
/// deleting namespace's orphan alive (the replica-set transaction paths used
/// to count across namespaces).
async fn assert_orphan_upstream_cleanup_is_namespace_scoped(db: &dyn DatabaseBackend) {
    use ferrum_edge::config::types::{Proxy, Upstream};

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let deleting = format!("orphan-a-{suffix}");
    let other = format!("orphan-b-{suffix}");
    for namespace in [&deleting, &other] {
        for upstream_id in ["shared-delete", "shared-cleanup"] {
            let upstream: Upstream = serde_json::from_value(json!({
                "id": upstream_id,
                "namespace": namespace,
                "targets": [{"host": "backend.example.com", "port": 8080}]
            }))
            .unwrap();
            db.create_upstream(&upstream).await.unwrap();
            let proxy: Proxy = serde_json::from_value(json!({
                "id": format!("proxy-{upstream_id}"),
                "namespace": namespace,
                "listen_path": format!("/{upstream_id}"),
                "backend_host": "backend.example.com",
                "backend_port": 8080,
                "upstream_id": upstream_id
            }))
            .unwrap();
            db.create_proxy(&proxy).await.unwrap();
        }
    }

    // Proxy delete with orphan cleanup.
    assert!(
        db.delete_proxy(&deleting, "proxy-shared-delete")
            .await
            .unwrap()
    );
    assert!(
        db.get_upstream(&deleting, "shared-delete")
            .await
            .unwrap()
            .is_none(),
        "the deleting namespace's orphaned upstream must be cascade-deleted"
    );
    assert!(
        db.get_upstream(&other, "shared-delete")
            .await
            .unwrap()
            .is_some(),
        "the other namespace's referenced upstream must survive"
    );

    // Explicit orphan cleanup after a delete that skipped it.
    assert!(
        db.delete_proxy_with_orphan_cleanup(&deleting, "proxy-shared-cleanup", false)
            .await
            .unwrap()
    );
    assert!(
        db.get_upstream(&deleting, "shared-cleanup")
            .await
            .unwrap()
            .is_some()
    );
    db.cleanup_orphaned_upstream(&deleting, "shared-cleanup")
        .await
        .unwrap();
    assert!(
        db.get_upstream(&deleting, "shared-cleanup")
            .await
            .unwrap()
            .is_none(),
        "cleanup_orphaned_upstream must ignore other namespaces' references"
    );
    assert!(
        db.get_upstream(&other, "shared-cleanup")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
#[ignore = "Requires PostgreSQL supplied by POSTGRES_URL"]
async fn postgres_conditional_restore_checks_state_and_lease_in_transaction() {
    let url = std::env::var("POSTGRES_URL").expect("POSTGRES_URL is required");
    let db = DatabaseStore::connect_with_pool_config("postgres", &url, DbPoolConfig::default())
        .await
        .unwrap();
    assert_transaction_precondition(&db).await;
    assert_batch_proxy_scoped_plugin_association_parity(&db).await;
    assert_batch_admission_sees_implied_proxy_associations(&db).await;
    assert_conditional_restore_checks_plugin_attachments(&db).await;
    let db = Arc::new(db);
    assert_undecodable_resources_are_named(db.clone(), RawStore::Sql(db.clone())).await;
    assert_undecodable_resources_are_repaired(db.clone(), RawStore::Sql(db.clone())).await;
    assert_postgres_names_a_resource_damaged_after_the_first_read(db.clone()).await;
    assert_sql_deployment_raw_preservation(db.clone(), "postgres", &url).await;
    crate::integration::consumer_delta_quarantine_tests::assert_consumer_delta_quarantine_contract(
        db.as_ref(),
        |namespace, id, secret| {
            let store = db.clone();
            async move {
                crate::integration::consumer_delta_quarantine_tests::corrupt_sql_hmac_secret(
                    &store, &namespace, &id, &secret,
                )
                .await
            }
        },
    )
    .await;
    crate::integration::admin_plugin_graph_scope_tests::assert_policy_neighborhood_matches_restricted_graph(
        db.as_ref(),
    )
    .await;
    assert_deployment_mutation_contract(db.clone()).await;
    assert_deployment_cancellation_and_live_ack(db.clone()).await;
    assert_deployment_concurrent_writer_fences(db.clone()).await;
    let stalled_db = DatabaseStore::connect_with_pool_config(
        "postgres",
        &url,
        DbPoolConfig {
            statement_timeout_seconds: 0,
            ..DbPoolConfig::default()
        },
    )
    .await
    .unwrap();
    assert_postgres_stalled_cleanup_is_bounded(Arc::new(stalled_db)).await;
    assert_tls_record_conditional_writes(db.clone()).await;
    assert_sql_restore_renewal(db.clone()).await;
    assert_http_restore_spans_keeper_renewal(db).await;
}

#[tokio::test]
#[ignore = "Requires MySQL supplied by MYSQL_URL"]
async fn mysql_conditional_restore_checks_state_and_lease_in_transaction() {
    let url = std::env::var("MYSQL_URL").expect("MYSQL_URL is required");
    let db = DatabaseStore::connect_with_pool_config("mysql", &url, DbPoolConfig::default())
        .await
        .unwrap();
    assert_transaction_precondition(&db).await;
    assert_batch_proxy_scoped_plugin_association_parity(&db).await;
    assert_batch_admission_sees_implied_proxy_associations(&db).await;
    assert_conditional_restore_checks_plugin_attachments(&db).await;
    assert_mysql_refuses_values_too_long_for_a_column(&db, &url).await;
    let db = Arc::new(db);
    assert_undecodable_resources_are_named(db.clone(), RawStore::Sql(db.clone())).await;
    assert_undecodable_resources_are_repaired(db.clone(), RawStore::Sql(db.clone())).await;
    assert_sql_deployment_raw_preservation(db.clone(), "mysql", &url).await;
    crate::integration::consumer_delta_quarantine_tests::assert_consumer_delta_quarantine_contract(
        db.as_ref(),
        |namespace, id, secret| {
            let store = db.clone();
            async move {
                crate::integration::consumer_delta_quarantine_tests::corrupt_sql_hmac_secret(
                    &store, &namespace, &id, &secret,
                )
                .await
            }
        },
    )
    .await;
    crate::integration::admin_plugin_graph_scope_tests::assert_policy_neighborhood_matches_restricted_graph(
        db.as_ref(),
    )
    .await;
    assert_deployment_mutation_contract(db.clone()).await;
    assert_deployment_cancellation_and_live_ack(db.clone()).await;
    assert_deployment_concurrent_writer_fences(db.clone()).await;
    assert_tls_record_conditional_writes(db.clone()).await;
    assert_sql_restore_renewal(db.clone()).await;
    assert_http_restore_spans_keeper_renewal(db).await;
}

/// The same contract runs inside the required SQLite and three live-store gates.
async fn assert_deployment_mutation_contract(db: Arc<dyn DatabaseBackend>) {
    use ferrum_edge::_test_support::{
        AtomicBatchFault, AtomicBatchPhase, set_atomic_batch_fault_for_test,
    };
    use ferrum_edge::config::db_backend::{
        NamespaceConfigAdmissionLeaseRef, NamespacePreconditionFailed, SnapshotDigest,
        is_batch_admission_lease_lost,
    };
    use ferrum_edge::config::deployment_mutation::{
        DeploymentPrecondition, is_deployment_commit_outcome_unknown,
    };
    use ferrum_edge::config::types::Consumer;

    assert_deployment_external_dependencies_refused(db.clone()).await;
    assert_issued_deployment_evidence_authorizes_the_transaction(db.clone()).await;

    let validation_http_client = ferrum_edge::plugins::PluginHttpClient::default();
    let namespace = format!("deployment-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let mut document = json!({
        "openapi": "3.0.3", "info": {"title": "Deployment", "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "deployment", "listen_path": "/deployment",
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-plugins": [{"id": "generated", "plugin_name": "cors",
            "config": {"allowed_origins": ["https://original.example"]}}]
    });
    let imported = send_ns(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let spec_id = imported.body["id"].as_str().unwrap().to_string();
    let replace_path = format!("/api-specs/{spec_id}?conditional=true");
    let remove_path = "/proxies/deployment?conditional=true&cleanup_orphaned_upstream=false";
    // Historical credential representations and timestamps survive without
    // restore's normalization, credential preparation or trust re-publication.
    let consumer: Consumer = serde_json::from_value(json!({
        "namespace": namespace, "id": "historical", "username": "historical",
        "credentials": {"custom": [{"legacy": "  value  ", "nested": {"unknown": true}}]},
        "created_at": "2000-01-01T00:00:00Z", "updated_at": "2001-01-01T00:00:00Z"
    }))
    .unwrap();
    db.create_consumer(&consumer).await.unwrap();
    let trust = deployment_trust_record(&namespace);
    db.create_gateway_trust_bundle(&trust).await.unwrap();
    let trust_before = db
        .get_namespace_gateway_trust_bundle(&namespace)
        .await
        .unwrap()
        .unwrap();
    for (path, body) in [
        (
            "/upstreams",
            json!({"id": "retained", "name": "retained", "targets": [
                {"host": "backend.example.com", "port": 8080}
            ]}),
        ),
        (
            "/plugins/config",
            json!({"id": "shared", "plugin_name": "cors", "scope": "proxy_group",
                "config": {"allowed_origins": ["https://shared.example"]},
                "labels": {"unknown-owner-metadata": "retained"}}),
        ),
        (
            "/proxies",
            json!({"id": "unrelated", "listen_path": "/unrelated",
                "backend_host": "unrelated.example.com", "backend_port": 8080,
                "plugins": [{"plugin_config_id": "shared"}],
                "labels": {"unrelated-unknown": "keep"}}),
        ),
    ] {
        let result = send_ns(
            Method::POST,
            &base,
            path,
            &admin_token(),
            None,
            Some(&body),
            &namespace,
        )
        .await;
        assert_eq!(result.status, 201, "{}", result.body);
    }
    let mut target = get_ns(&base, "/proxies/deployment", &namespace).await.body;
    target["upstream_id"] = json!("retained");
    target["plugins"]
        .as_array_mut()
        .unwrap()
        .push(json!({"plugin_config_id": "shared"}));
    let updated = send_ns(
        Method::PUT,
        &base,
        "/proxies/deployment",
        &admin_token(),
        None,
        Some(&target),
        &namespace,
    )
    .await;
    assert_eq!(updated.status, 200, "{}", updated.body);

    let opened = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    assert_eq!(
        opened.etag.as_ref().unwrap(),
        opened.body["namespace_etag"].as_str().unwrap()
    );
    assert_eq!(opened.body["api_specs"][0]["id"], spec_id);
    // Stored spec documents appear only as digest and length, once per view.
    let stored = db.load_deployment_snapshot(&namespace).await.unwrap();
    let spec_content = &opened.body["api_specs"][0]["spec_content"];
    assert_eq!(
        spec_content["len"],
        stored.snapshot().api_specs[0].spec_content.len()
    );
    assert_eq!(spec_content["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        opened.body["api_specs"],
        opened.body["evidence"]["resources"][5]
    );
    // One base64 copy of the stored bytes travels outside the evidence.
    let content = &opened.body["api_spec_contents"][0];
    assert_eq!(content["id"], spec_id);
    let encoded = content["spec_content_base64"].as_str().unwrap();
    let decoded = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap()
    };
    assert_eq!(decoded, stored.snapshot().api_specs[0].spec_content);
    assert!(
        !opened.body["evidence"].to_string().contains(encoded),
        "stored bytes must not enter the digested evidence"
    );
    for header in [
        None,
        Some("*"),
        Some(r#""row-token""#),
        Some(r#"W/"deployment-v1-00000000000000000000000000000000""#),
        Some(concat!(
            "\"deployment-v1-00000000000000000000000000000000\",",
            "\"deployment-v1-00000000000000000000000000000000\""
        )),
    ] {
        for (method, path, body) in [
            (Method::DELETE, remove_path, None),
            (Method::PUT, replace_path.as_str(), Some(&document)),
        ] {
            let result = send_ns(
                method,
                &base,
                path,
                &admin_token(),
                header,
                body,
                &namespace,
            )
            .await;
            assert_eq!(result.status, 400, "{}", result.body);
        }
    }
    for path in [
        "/proxies/deployment?conditional=true",
        "/proxies/deployment?conditional=false&cleanup_orphaned_upstream=false",
        "/proxies/deployment?conditional=true&conditional=true&cleanup_orphaned_upstream=false",
        "/proxies/deployment?conditional=true&cleanup_orphaned_upstream=false&apply=async",
        "/proxies/deployment",
    ] {
        let result = send_ns(
            Method::DELETE,
            &base,
            path,
            &admin_token(),
            opened.etag.as_deref(),
            None,
            &namespace,
        )
        .await;
        assert_eq!(result.status, 400, "{}", result.body);
    }
    for suffix in [
        "",
        "?conditional=false",
        "?conditional=true&conditional=true",
        "?conditional=true&apply=async",
    ] {
        let result = send_ns(
            Method::PUT,
            &base,
            &format!("/api-specs/{spec_id}{suffix}"),
            &admin_token(),
            opened.etag.as_deref(),
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(result.status, 400, "{}", result.body);
    }
    for (method, path) in [
        (Method::PUT, "/proxies/deployment?conditional=true"),
        (Method::DELETE, "/plugins/config/generated?conditional=true"),
        (Method::POST, "/api-specs?conditional=true"),
    ] {
        let unsupported = send_ns(
            method,
            &base,
            path,
            &admin_token(),
            opened.etag.as_deref(),
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(unsupported.status, 400, "{}", unsupported.body);
    }
    let duplicate = reqwest::Client::new()
        .delete(format!("{base}{remove_path}"))
        .bearer_auth(admin_token())
        .header("X-Ferrum-Namespace", &namespace)
        .header("If-Match", opened.etag.as_ref().unwrap())
        .header("If-Match", opened.etag.as_ref().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status().as_u16(), 400);
    assert_eq!(
        get_ns(&base, "/deployment-snapshot?conditional=true", &namespace)
            .await
            .status,
        400
    );

    let missing_sequence = db.latest_change_sequence(&namespace).await.unwrap();
    for (method, path, body) in [
        (
            Method::DELETE,
            "/proxies/missing?conditional=true&cleanup_orphaned_upstream=false",
            None,
        ),
        (
            Method::PUT,
            "/api-specs/missing?conditional=true",
            Some(&document),
        ),
    ] {
        let missing = send_ns(
            method,
            &base,
            path,
            &admin_token(),
            opened.etag.as_deref(),
            body,
            &namespace,
        )
        .await;
        assert_eq!(missing.status, 409, "{}", missing.body);
        assert_eq!(missing.body["durable"], "not_committed");
        assert_eq!(missing.body["live"], "unconfirmed");
        assert_eq!(missing.body["recovery_cleanup_authorized"], false);
        let unchanged = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(unchanged.status, 200);
        assert!(unchanged.etag == opened.etag, "original authority changed");
        assert!(
            unchanged.body == opened.body,
            "missing-target refusal changed persisted deployment evidence"
        );
        assert_eq!(
            db.latest_change_sequence(&namespace).await.unwrap(),
            missing_sequence
        );
    }

    // Writes after the original evidence must invalidate both owner operations,
    // including document-only spec drift and unrelated rows in this namespace.
    for mutation in ["hosts", "plugin", "spec", "unrelated"] {
        let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
        let (path, changed) = match mutation {
            "hosts" => {
                let mut proxy = get_ns(&base, "/proxies/deployment", &namespace).await.body;
                proxy["hosts"] = json!(["operator.example"]);
                ("/proxies/deployment".to_string(), Some(proxy))
            }
            "plugin" => {
                let mut plugin = get_ns(&base, "/plugins/config/generated", &namespace)
                    .await
                    .body;
                plugin["config"] = json!({"allowed_origins": ["https://operator.example"]});
                (
                    "/plugins/config/generated?expected_proxy_ids=".to_string(),
                    Some(plugin),
                )
            }
            "spec" => {
                document["info"]["description"] = json!("operator changed spec");
                (format!("/api-specs/{spec_id}"), Some(document.clone()))
            }
            _ => {
                let mut changed = consumer.clone();
                changed.acl_groups = vec!["operator".to_string()];
                db.update_consumer(&changed, &BatchConfigWriteMode::Admission)
                    .await
                    .unwrap();
                (String::new(), None)
            }
        };
        if let Some(changed) = changed {
            let updated = send_ns(
                Method::PUT,
                &base,
                &path,
                &admin_token(),
                None,
                Some(&changed),
                &namespace,
            )
            .await;
            assert_eq!(updated.status, 200, "{}", updated.body);
        }
        let current = db
            .load_deployment_snapshot(&namespace)
            .await
            .unwrap()
            .representation()
            .unwrap();
        for (method, path, body) in [
            (Method::DELETE, remove_path, None),
            (Method::PUT, replace_path.as_str(), Some(&document)),
        ] {
            let result = send_ns(
                method,
                &base,
                path,
                &admin_token(),
                original.etag.as_deref(),
                body,
                &namespace,
            )
            .await;
            assert_eq!(result.status, 412, "{}", result.body);
            assert_eq!(result.body["recovery_cleanup_authorized"], false);
        }
        assert_eq!(
            db.load_deployment_snapshot(&namespace)
                .await
                .unwrap()
                .representation()
                .unwrap(),
            current
        );
        // Bypass the handler's initial comparison to exercise the transaction
        // boundary itself, retaining the original representation on both calls.
        let owner = uuid::Uuid::new_v4().to_string();
        let generation =
            acquire_namespace_config_admission_lease_after_handler(db.as_ref(), &namespace, &owner)
                .await;
        let precondition = DeploymentPrecondition {
            namespace: &namespace,
            expected: SnapshotDigest::of_representation(&original.body["evidence"]).unwrap(),
            validation_http_client: &validation_http_client,
            lease: NamespaceConfigAdmissionLeaseRef {
                owner: &owner,
                generation,
            },
        };
        let error = db
            .remove_deployment_conditionally("deployment", &precondition)
            .await
            .unwrap_err();
        assert!(error.chain().any(|e| e.is::<NamespacePreconditionFailed>()));
        let snapshot = db.load_deployment_snapshot(&namespace).await.unwrap();
        let spec = &snapshot.snapshot().api_specs[0];
        let bundle = deployment_bundle(&snapshot, "deployment", &spec_id);
        let error = db
            .replace_deployment_conditionally(&bundle, spec, &precondition)
            .await
            .unwrap_err();
        assert!(error.chain().any(|e| e.is::<NamespacePreconditionFailed>()));
        db.release_namespace_config_admission_lease(&namespace, &owner)
            .await
            .unwrap();
    }

    // An unrelated tenant write must not invalidate this tenant's authority.
    let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
    let other: Consumer = serde_json::from_value(json!({
        "namespace": format!("other-{}", uuid::Uuid::new_v4()),
        "id": "other", "username": "other", "credentials": {}
    }))
    .unwrap();
    db.create_consumer(&other).await.unwrap();
    assert_eq!(
        get_ns(&base, "/deployment-snapshot", &namespace).await.etag,
        original.etag
    );

    // Entry loss with matching evidence cannot authorize either mutation.
    let snapshot = db.load_deployment_snapshot(&namespace).await.unwrap();
    let exact = snapshot.digest().unwrap();
    let spec = &snapshot.snapshot().api_specs[0];
    let bundle = deployment_bundle(&snapshot, "deployment", &spec_id);
    let precondition = DeploymentPrecondition {
        namespace: &namespace,
        expected: exact,
        validation_http_client: &validation_http_client,
        lease: NamespaceConfigAdmissionLeaseRef {
            owner: "missing-owner",
            generation: 999,
        },
    };
    let error = db
        .remove_deployment_conditionally("deployment", &precondition)
        .await
        .unwrap_err();
    assert!(is_batch_admission_lease_lost(&error));
    // Lease loss is raised before commit: known not committed.
    assert!(!is_deployment_commit_outcome_unknown(&error));
    let error = db
        .replace_deployment_conditionally(&bundle, spec, &precondition)
        .await
        .unwrap_err();
    assert!(is_batch_admission_lease_lost(&error));
    assert!(!is_deployment_commit_outcome_unknown(&error));

    // Failure immediately before commit must roll back both operations and
    // retain the original token, without compensation or freshly read retries.
    let sequence_before_fault = db.latest_change_sequence(&namespace).await.unwrap();
    for (method, path, body) in [
        (Method::DELETE, remove_path, None),
        (Method::PUT, replace_path.as_str(), Some(&document)),
    ] {
        set_atomic_batch_fault_for_test(
            &namespace,
            Some(AtomicBatchFault::new(AtomicBatchPhase::Commit, 0)),
        );
        let failed = send_ns(
            method,
            &base,
            path,
            &admin_token(),
            original.etag.as_deref(),
            body,
            &namespace,
        )
        .await;
        set_atomic_batch_fault_for_test(&namespace, None);
        assert_eq!(failed.status, 503, "{}", failed.body);
        // A failure raised before commit is attempted rolls back: it is known
        // not to have committed. Only a failed commit reports `unknown`.
        assert_eq!(failed.body["durable"], "not_committed");
        assert_eq!(failed.body["live"], "unconfirmed");
        assert_eq!(failed.body["recovery_cleanup_authorized"], false);
        let unchanged = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert!(unchanged.etag == original.etag);
        assert!(
            unchanged.body == original.body,
            "pre-commit persistence failure changed complete typed/raw evidence; differing keys: {:?}",
            original
                .body
                .as_object()
                .unwrap()
                .keys()
                .filter(|key| unchanged.body.get(*key) != original.body.get(*key))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            db.latest_change_sequence(&namespace).await.unwrap(),
            sequence_before_fault
        );
    }

    let consumer_before = db
        .get_consumer(&namespace, "historical")
        .await
        .unwrap()
        .unwrap();
    let unrelated_before = db
        .get_proxy_for_write(&namespace, "unrelated")
        .await
        .unwrap()
        .unwrap();
    let shared_before = db
        .get_plugin_config(&namespace, "shared")
        .await
        .unwrap()
        .unwrap();
    let upstream_before = db
        .get_upstream(&namespace, "retained")
        .await
        .unwrap()
        .unwrap();
    let generated_before = db
        .get_plugin_config(&namespace, "generated")
        .await
        .unwrap()
        .unwrap();
    document["x-ferrum-proxy"]["backend_host"] = json!("replacement.example.com");
    let replaced = send_ns(
        Method::PUT,
        &base,
        &replace_path,
        &admin_token(),
        original.etag.as_deref(),
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(replaced.status, 200, "{}", replaced.body);
    assert_eq!(replaced.body["durable"], "committed");
    // No serving poll loop: a durable-only acknowledgement forbids cleanup.
    assert_eq!(replaced.body["live"], "not_applicable");
    assert_eq!(replaced.body["recovery_cleanup_authorized"], false);
    let target = db
        .get_proxy_for_write(&namespace, "deployment")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(target.backend_host, "replacement.example.com");
    assert!(
        target
            .plugins
            .iter()
            .any(|a| a.plugin_config_id == "shared")
    );
    assert_eq!(
        db.get_plugin_config(&namespace, "generated")
            .await
            .unwrap()
            .unwrap()
            .created_at,
        generated_before.created_at
    );
    assert_eq!(
        db.get_plugin_config(&namespace, "generated")
            .await
            .unwrap()
            .unwrap()
            .updated_at,
        generated_before.updated_at
    );
    // Reattach the last-referenced hand-owned upstream before exact removal.
    let mut target = get_ns(&base, "/proxies/deployment", &namespace).await.body;
    target["upstream_id"] = json!("retained");
    let updated = send_ns(
        Method::PUT,
        &base,
        "/proxies/deployment",
        &admin_token(),
        None,
        Some(&target),
        &namespace,
    )
    .await;
    assert_eq!(updated.status, 200, "{}", updated.body);
    let exact = get_ns(&base, "/deployment-snapshot", &namespace).await;
    let removed = send_ns(
        Method::DELETE,
        &base,
        remove_path,
        &admin_token(),
        exact.etag.as_deref(),
        None,
        &namespace,
    )
    .await;
    assert_eq!(removed.status, 200, "{}", removed.body);
    assert_eq!(removed.body["durable"], "committed");
    assert_eq!(removed.body["recovery_cleanup_authorized"], false);
    assert!(
        db.get_proxy_for_write(&namespace, "deployment")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.get_api_spec(&namespace, &spec_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.get_plugin_config(&namespace, "generated")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        serde_json::to_value(
            db.get_consumer(&namespace, "historical")
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap()
            == serde_json::to_value(consumer_before).unwrap(),
        "stored credential preservation mismatch"
    );
    assert_eq!(
        serde_json::to_value(
            db.get_proxy_for_write(&namespace, "unrelated")
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(unrelated_before).unwrap()
    );
    assert_eq!(
        serde_json::to_value(
            db.get_plugin_config(&namespace, "shared")
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(shared_before).unwrap()
    );
    assert_eq!(
        serde_json::to_value(
            db.get_upstream(&namespace, "retained")
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(upstream_before).unwrap()
    );
    assert_eq!(
        db.get_namespace_gateway_trust_bundle(&namespace)
            .await
            .unwrap()
            .unwrap(),
        trust_before
    );
}

/// The evidence issued by `GET /deployment-snapshot` digests to exactly what
/// the store recomputes inside its mutation transaction, so issued authority
/// is spendable at the transaction boundary itself, not only via a fresh read.
async fn assert_issued_deployment_evidence_authorizes_the_transaction(
    db: Arc<dyn DatabaseBackend>,
) {
    use ferrum_edge::config::db_backend::{NamespaceConfigAdmissionLeaseRef, SnapshotDigest};
    use ferrum_edge::config::deployment_mutation::DeploymentPrecondition;

    let validation_http_client = ferrum_edge::plugins::PluginHttpClient::default();
    let namespace = format!("issued-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let document = json!({
        "openapi": "3.0.3", "info": {"title": "Issued", "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "issued", "listen_path": "/issued",
            "backend_host": "backend.example.com", "backend_port": 8080}
    });
    let imported = send_ns(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let spec_id = imported.body["id"].as_str().unwrap().to_string();

    let issued = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(issued.status, 200, "{}", issued.body);
    let expected = SnapshotDigest::of_representation(&issued.body["evidence"]).unwrap();
    // The issued evidence and the streamed store digest are one computation.
    assert_eq!(
        db.load_deployment_snapshot(&namespace)
            .await
            .unwrap()
            .digest()
            .unwrap(),
        expected
    );
    // Reissuing an unchanged namespace yields the same authority.
    assert_eq!(
        get_ns(&base, "/deployment-snapshot", &namespace).await.etag,
        issued.etag
    );

    let owner = uuid::Uuid::new_v4().to_string();
    let generation =
        acquire_namespace_config_admission_lease_after_handler(db.as_ref(), &namespace, &owner)
            .await;
    let precondition = DeploymentPrecondition {
        namespace: &namespace,
        expected,
        validation_http_client: &validation_http_client,
        lease: NamespaceConfigAdmissionLeaseRef {
            owner: &owner,
            generation,
        },
    };
    db.remove_deployment_conditionally("issued", &precondition)
        .await
        .unwrap();
    db.release_namespace_config_admission_lease(&namespace, &owner)
        .await
        .unwrap();
    assert!(
        db.get_proxy_for_write(&namespace, "issued")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.get_api_spec(&namespace, &spec_id)
            .await
            .unwrap()
            .is_none()
    );
}

/// Each dependency shape allows metadata-only replacement, then retains one
/// original authority through conditional refusals and ordinary error contracts.
async fn assert_deployment_external_dependencies_refused(db: Arc<dyn DatabaseBackend>) {
    use ferrum_edge::config::types::{Consumer, Proxy};

    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    for external_mesh in [false, true] {
        let namespace = format!("deployment-dependency-{}", uuid::Uuid::new_v4());
        let mut document = json!({
            "openapi": "3.0.3", "info": {"title": "Dependency", "version": "1"},
            "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
            "x-ferrum-proxy": {"id": "dependency", "listen_path": "/dependency",
                "backend_host": "backend.example.com", "backend_port": 8080},
            "x-ferrum-upstream": {"id": "owned-upstream", "name": "owned-upstream",
                "targets": [{"host": "backend.example.com", "port": 8080}]},
            "x-ferrum-plugins": [{"id": "owned-plugin", "plugin_name": "cors",
                "config": {"allowed_origins": ["https://original.example"]}}]
        });
        let imported = send_ns(
            Method::POST,
            &base,
            "/api-specs",
            &admin_token(),
            None,
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(imported.status, 201, "{}", imported.body);
        let spec_id = imported.body["id"].as_str().unwrap();
        let mut external_proxy = json!({
            "id": "external", "listen_path": "/external",
            "backend_host": "external.example.com", "backend_port": 8080,
            "labels": {"future-owner-metadata": "retained"}
        });
        if !external_mesh {
            external_proxy["upstream_id"] = json!("owned-upstream");
        }
        let sequence_before_admission = db.latest_change_sequence(&namespace).await.unwrap();
        let created = send_ns(
            Method::POST,
            &base,
            "/proxies",
            &admin_token(),
            None,
            Some(&external_proxy),
            &namespace,
        )
        .await;
        if external_mesh {
            assert_eq!(created.status, 201, "{}", created.body);
        } else {
            // Ordinary admission must still reject a hand-managed proxy that
            // attaches a spec-owned upstream. Seed the historical relationship
            // through persistence so the removal guard can be exercised.
            assert_eq!(created.status, 400, "{}", created.body);
            assert!(created.body.to_string().contains("is owned by api_spec"));
            assert!(
                db.get_proxy_for_write(&namespace, "external")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                db.latest_change_sequence(&namespace).await.unwrap(),
                sequence_before_admission
            );
            external_proxy["namespace"] = json!(namespace);
            let historical: Proxy = serde_json::from_value(external_proxy).unwrap();
            db.create_proxy(&historical).await.unwrap();
        }
        if external_mesh {
            let plugin = send_ns(
                Method::POST,
                &base,
                "/plugins/config",
                &admin_token(),
                None,
                Some(&json!({
                    "id": "external-mesh", "plugin_name": "mesh_route_dispatch",
                    "scope": "global", "enabled": true,
                    "config": {"rules": [{"match": {"methods": ["GET"]},
                        "destination": {"upstream_id": "owned-upstream"}}]},
                    "labels": {"future-owner-metadata": "retained"}
                })),
                &namespace,
            )
            .await;
            assert_eq!(plugin.status, 201, "{}", plugin.body);
        }
        let consumer: Consumer = serde_json::from_value(json!({
            "namespace": namespace, "id": "historical", "username": "historical",
            "credentials": {"custom": [{"legacy": "  dependency-canary  ",
                "future": {"preserve": true}}]},
            "created_at": "2000-01-01T00:00:00Z", "updated_at": "2001-01-01T00:00:00Z"
        }))
        .unwrap();
        db.create_consumer(&consumer).await.unwrap();
        db.create_gateway_trust_bundle(&deployment_trust_record(&namespace))
            .await
            .unwrap();

        // Ordinary metadata-only PUT still takes the matching-resource shortcut
        // while an external owner references the generated upstream.
        let proxy_before = get_ns(&base, "/proxies/dependency", &namespace).await;
        assert_eq!(proxy_before.status, 200);
        assert!(proxy_before.etag.is_some());
        let ordinary_replace = format!("/api-specs/{spec_id}");
        document["info"]["description"] = json!("metadata-only update");
        let metadata = send_ns(
            Method::PUT,
            &base,
            &ordinary_replace,
            &admin_token(),
            None,
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(metadata.status, 200, "{}", metadata.body);
        let proxy_after = get_ns(&base, "/proxies/dependency", &namespace).await;
        assert_eq!(proxy_after.status, 200);
        assert!(proxy_after.etag == proxy_before.etag);
        assert!(proxy_after.body == proxy_before.body);

        // Conditional metadata-only PUT also preserves the complete resource
        // graph while committing a covering proxy change for acknowledgement.
        let metadata_before = db.load_deployment_snapshot(&namespace).await.unwrap();
        let metadata_authority = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(metadata_authority.status, 200);
        assert!(metadata_authority.etag.is_some());
        assert!(metadata_authority.body["evidence"] == metadata_before.representation().unwrap());
        let sequence_before_metadata = db.latest_change_sequence(&namespace).await.unwrap();
        assert_eq!(
            metadata_before.snapshot().change_sequence,
            sequence_before_metadata
        );
        let conditional_replace = format!("{ordinary_replace}?conditional=true");
        document["info"]["description"] = json!("conditional metadata-only update");
        let metadata = send_ns(
            Method::PUT,
            &base,
            &conditional_replace,
            &admin_token(),
            metadata_authority.etag.as_deref(),
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(metadata.status, 200, "{}", metadata.body);
        assert_eq!(metadata.body["profile"], "deployment-v1");
        assert_eq!(metadata.body["id"], spec_id);
        assert_eq!(metadata.body["durable"], "committed");
        assert_eq!(metadata.body["live"], "not_applicable");
        assert_eq!(metadata.body["recovery_cleanup_authorized"], false);
        assert!(!metadata.body.to_string().contains("dependency-canary"));
        let proxy_after = get_ns(&base, "/proxies/dependency", &namespace).await;
        assert_eq!(proxy_after.status, 200);
        assert!(proxy_after.etag == proxy_before.etag);
        assert!(proxy_after.body == proxy_before.body);
        let stored_before = db.load_deployment_snapshot(&namespace).await.unwrap();
        let resources_before = metadata_before.snapshot().representation().unwrap();
        let resources_after = stored_before.snapshot().representation().unwrap();
        // These members cover proxies, consumers, upstreams, plugins, trust and
        // namespace metadata; only the spec and covering sequence may change.
        for index in [0, 1, 2, 3, 4, 6] {
            assert!(
                resources_after[index] == resources_before[index],
                "metadata-only replacement changed typed resource evidence at {index}"
            );
        }
        assert_eq!(
            stored_before.stored.as_object().unwrap().len(),
            metadata_before.stored.as_object().unwrap().len()
        );
        // Compare every non-spec raw table/document, including unknown columns,
        // association metadata, credential maps and identity reservation rows.
        for (name, rows) in metadata_before.stored.as_object().unwrap() {
            if name != "api_specs" {
                assert!(
                    stored_before.stored.get(name) == Some(rows),
                    "metadata-only replacement changed raw {name} evidence"
                );
            }
        }
        assert_eq!(metadata_before.snapshot().api_specs.len(), 1);
        assert_eq!(stored_before.snapshot().api_specs.len(), 1);
        let spec_before = &metadata_before.snapshot().api_specs[0];
        let spec_after = &stored_before.snapshot().api_specs[0];
        assert_eq!(spec_after.id, spec_before.id);
        assert_eq!(spec_after.proxy_id, spec_before.proxy_id);
        assert_eq!(spec_after.namespace, spec_before.namespace);
        assert_eq!(spec_after.created_at, spec_before.created_at);
        assert_eq!(spec_after.resource_hash, spec_before.resource_hash);
        assert_eq!(
            spec_after.description.as_deref(),
            Some("conditional metadata-only update")
        );
        assert_ne!(spec_after.content_hash, spec_before.content_hash);
        assert!(spec_after.spec_content != spec_before.spec_content);
        let sequence_after_metadata = db.latest_change_sequence(&namespace).await.unwrap();
        assert!(sequence_after_metadata > sequence_before_metadata);
        assert_eq!(
            stored_before.snapshot().change_sequence,
            sequence_after_metadata
        );
        let covering = db
            .load_incremental_config(&namespace, sequence_before_metadata)
            .await
            .unwrap();
        assert_eq!(covering.sequence_cursor, sequence_after_metadata);
        assert_eq!(covering.added_or_modified_proxies.len(), 1);
        assert_eq!(covering.added_or_modified_proxies[0].id, "dependency");
        assert!(covering.removed_proxy_ids.is_empty());
        assert!(covering.added_or_modified_consumers.is_empty());
        assert!(covering.removed_consumer_ids.is_empty());
        assert!(covering.added_or_modified_plugin_configs.is_empty());
        assert!(covering.removed_plugin_config_ids.is_empty());
        assert!(covering.added_or_modified_upstreams.is_empty());
        assert!(covering.removed_upstream_ids.is_empty());

        let config = &stored_before.snapshot().config;
        assert_eq!(stored_before.snapshot().api_specs.len(), 1);
        assert_eq!(stored_before.snapshot().api_specs[0].id, spec_id);
        assert_eq!(config.proxies.len(), 2);
        assert_eq!(config.upstreams.len(), 1);
        assert_eq!(config.upstreams[0].id, "owned-upstream");
        assert_eq!(config.upstreams[0].api_spec_id.as_deref(), Some(spec_id));
        let plugin_count = if external_mesh { 2 } else { 1 };
        assert_eq!(config.plugin_configs.len(), plugin_count);
        let owned_plugin = config
            .plugin_configs
            .iter()
            .find(|p| p.id == "owned-plugin")
            .unwrap();
        assert_eq!(owned_plugin.api_spec_id.as_deref(), Some(spec_id));
        let external = config.proxies.iter().find(|p| p.id == "external").unwrap();
        assert!(external.api_spec_id.is_none());
        if external_mesh {
            assert!(external.upstream_id.is_none());
            let plugin = config
                .plugin_configs
                .iter()
                .find(|p| p.id == "external-mesh")
                .unwrap();
            assert!(plugin.enabled);
            assert!(plugin.api_spec_id.is_none());
            assert_eq!(
                plugin.config["rules"][0]["destination"]["upstream_id"],
                "owned-upstream"
            );
        } else {
            assert_eq!(external.upstream_id.as_deref(), Some("owned-upstream"));
        }
        assert_eq!(config.consumers.len(), 1);
        assert!(
            serde_json::to_value(&config.consumers[0]).unwrap()
                == serde_json::to_value(&consumer).unwrap(),
            "historical credential evidence changed during setup"
        );
        let evidence_before = stored_before.representation().unwrap();
        // Successful metadata replacement advances authority legitimately.
        // Capture refusal authority once here and retain it for every refusal.
        let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(original.status, 200);
        assert!(original.etag.is_some());
        assert!(original.etag != metadata_authority.etag);
        assert!(original.body["evidence"] == evidence_before);
        assert!(original.body["namespace_etag"].as_str() == original.etag.as_deref());
        let sequence_before = db.latest_change_sequence(&namespace).await.unwrap();
        assert_eq!(sequence_before, sequence_after_metadata);

        // The shared helper's Display remains useful to ordinary store callers.
        // Mongo's ordinary PUT exercises its non-session guard here as well.
        let mut bundle = deployment_bundle(&stored_before, "dependency", spec_id);
        bundle.upstream = Some(config.upstreams[0].clone());
        bundle.proxy.backend_host = "replacement.example.com".to_string();
        let mut spec = stored_before.snapshot().api_specs[0].clone();
        spec.resource_hash = ferrum_edge::admin::api_specs::hash_resource_bundle(&bundle).unwrap();
        let error = db
            .replace_api_spec_bundle(&bundle, &spec)
            .await
            .unwrap_err();
        let expected_message = if external_mesh {
            format!(
                "mesh_route_dispatch plugin_config \"external-mesh\" references a spec-owned \
                 upstream \"owned-upstream\" from api_spec {spec_id:?}; \
                 detach it before replacing or deleting the API spec"
            )
        } else {
            format!(
                "proxy \"external\" references a spec-owned upstream \"owned-upstream\" \
                 from api_spec {spec_id:?}; detach it before replacing or deleting the API spec"
            )
        };
        assert_eq!(error.to_string(), expected_message);

        // Change resources, not just spec metadata, so PUT must reach the
        // external dependency guard rather than its matching-resource shortcut.
        document["x-ferrum-proxy"]["backend_host"] = json!("replacement.example.com");
        document["x-ferrum-upstream"]["targets"][0]["host"] = json!("replacement.example.com");
        document["x-ferrum-plugins"][0]["config"]["allowed_origins"] =
            json!(["https://replacement.example"]);
        let ordinary_remove = "/proxies/dependency?cleanup_orphaned_upstream=false";
        let conditional_remove =
            "/proxies/dependency?conditional=true&cleanup_orphaned_upstream=false";
        for conditional in [true, false, true] {
            for (method, ordinary_path, conditional_path, body, ordinary_status) in [
                (
                    Method::DELETE,
                    ordinary_remove,
                    conditional_remove,
                    None,
                    503,
                ),
                (
                    Method::PUT,
                    ordinary_replace.as_str(),
                    conditional_replace.as_str(),
                    Some(&document),
                    422,
                ),
            ] {
                let result = send_ns(
                    method,
                    &base,
                    if conditional {
                        conditional_path
                    } else {
                        ordinary_path
                    },
                    &admin_token(),
                    if conditional {
                        original.etag.as_deref()
                    } else {
                        None
                    },
                    body,
                    &namespace,
                )
                .await;
                if conditional {
                    assert_eq!(result.status, 409, "{}", result.body);
                    assert_eq!(result.body["durable"], "not_committed");
                    assert_eq!(result.body["live"], "unconfirmed");
                    assert_eq!(result.body["recovery_cleanup_authorized"], false);
                } else {
                    assert_eq!(result.status, ordinary_status, "{}", result.body);
                    assert!(result.body.get("durable").is_none());
                    assert!(result.body.get("recovery_cleanup_authorized").is_none());
                }
                assert!(!result.body.to_string().contains("dependency-canary"));
                let unchanged = get_ns(&base, "/deployment-snapshot", &namespace).await;
                assert_eq!(unchanged.status, 200);
                assert!(
                    unchanged.etag == original.etag,
                    "original authority changed"
                );
                assert!(
                    unchanged.body == original.body,
                    "external dependency refusal changed complete typed/raw evidence"
                );
                assert!(
                    db.load_deployment_snapshot(&namespace)
                        .await
                        .unwrap()
                        .representation()
                        .unwrap()
                        == evidence_before,
                    "external dependency refusal changed persisted resources or identity indexes"
                );
                assert_eq!(
                    db.latest_change_sequence(&namespace).await.unwrap(),
                    sequence_before
                );
            }
        }
    }
}

fn deployment_trust_record(
    namespace: &str,
) -> ferrum_edge::config::gateway_trust::GatewayTrustBundleRecord {
    use base64::Engine;
    use ferrum_edge::config::gateway_trust::GatewayTrustBundleRecord;
    use ferrum_edge::identity::TrustDomain;
    use ferrum_edge::modes::mesh::config::{TrustBundle, TrustBundleSet};

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).unwrap();
    GatewayTrustBundleRecord::new(
        namespace,
        namespace,
        TrustBundleSet {
            local: TrustBundle {
                trust_domain: TrustDomain::new("deployment.example").unwrap(),
                x509_authorities: vec![
                    base64::engine::general_purpose::STANDARD.encode(certificate.der()),
                ],
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Vec::new(),
        },
    )
}

fn deployment_bundle(
    snapshot: &ferrum_edge::config::deployment_mutation::DeploymentSnapshot,
    proxy_id: &str,
    spec_id: &str,
) -> ferrum_edge::admin::api_specs::ExtractedBundle {
    let typed = snapshot.snapshot();
    ferrum_edge::admin::api_specs::ExtractedBundle {
        proxy: typed
            .config
            .proxies
            .iter()
            .find(|p| p.id == proxy_id)
            .unwrap()
            .clone(),
        upstream: None,
        plugins: typed
            .config
            .plugin_configs
            .iter()
            .filter(|p| p.api_spec_id.as_deref() == Some(spec_id))
            .cloned()
            .collect(),
    }
}

/// A deployment mutation does not go through the shared mutation completion, so
/// it has to raise a control plane's poll wake on its own path.
#[tokio::test]
async fn control_plane_deployment_mutation_wakes_the_poll_loop_once() {
    let namespace = "deployment-wake";
    let dir = TempDir::new().unwrap();
    let wake = Arc::new(ConfigChangeWakeSignal::new());
    let mut state = admin_state(make_store(&dir).await, JWT_SECRET);
    state.mode = "cp".to_string();
    state.runtime_config_apply = Some(AdminWriteApply::Wake {
        scope: Arc::new(CpScope::Single(namespace.to_string())),
        signal: wake.clone(),
    });
    let (base, _shutdown) = start_admin(state).await;
    let created = send_ns(
        Method::POST,
        &base,
        "/proxies",
        &admin_token(),
        None,
        Some(&proxy("backend.example.com", 30_000)),
        namespace,
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.body);
    let snapshot = get_ns(&base, "/deployment-snapshot", namespace).await;

    let stale = "\"deployment-v1-00000000000000000000000000000000\"";
    for (if_match, expected_status, expected_wakes) in
        [(Some(stale), 412, 0), (snapshot.etag.as_deref(), 200, 1)]
    {
        let before = wake.signals_total();
        let removed = send_ns(
            Method::DELETE,
            &base,
            "/proxies/shared-proxy?conditional=true&cleanup_orphaned_upstream=false",
            &admin_token(),
            if_match,
            None,
            namespace,
        )
        .await;
        assert_eq!(removed.status, expected_status, "{}", removed.body);
        assert_eq!(wake.signals_total() - before, expected_wakes);
        if expected_status == 200 {
            assert_eq!(removed.body["live"], "not_applicable", "{}", removed.body);
        }
    }
}

async fn assert_deployment_cancellation_and_live_ack(db: Arc<dyn DatabaseBackend>) {
    use ferrum_edge::config::batch_atomicity::{
        ConditionalRestoreTestPause, set_conditional_restore_pause,
    };
    use ferrum_edge::config::runtime_config_apply::{LiveApplyCursor, RuntimeConfigApply};
    use std::time::Duration;

    for live in [false, true] {
        let namespace = format!("deployment-live-{}", uuid::Uuid::new_v4());
        let proxy: ferrum_edge::config::types::Proxy = serde_json::from_value(json!({
            "namespace": namespace, "id": "live", "listen_path": "/live-proxy",
            "backend_host": "backend.example.com", "backend_port": 8080
        }))
        .unwrap();
        db.create_proxy(&proxy).await.unwrap();
        let timeout = if live {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(200)
        };
        let apply = Arc::new(RuntimeConfigApply::with_timeout_at_epoch(
            namespace.clone(),
            db.config_topology_epoch(),
            0,
            timeout,
        ));
        let mut state = admin_state(db.clone(), JWT_SECRET);
        state.runtime_config_apply = Some(apply.clone().into());
        let (base, _shutdown) = start_admin(state).await;
        let snapshot = get_ns(&base, "/deployment-snapshot", &namespace).await;
        let path = "/proxies/live?conditional=true&cleanup_orphaned_upstream=false";
        let request = tokio::spawn({
            let base = base.clone();
            let namespace = namespace.clone();
            let token = snapshot.etag.clone();
            async move {
                send_ns(
                    Method::DELETE,
                    &base,
                    path,
                    &admin_token(),
                    token.as_deref(),
                    None,
                    &namespace,
                )
                .await
            }
        });
        if live {
            tokio::time::timeout(Duration::from_secs(10), async {
                while apply.wake_signal().signals_total() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            apply.record_accepted_cursor(LiveApplyCursor::new(
                db.config_topology_epoch(),
                db.latest_change_sequence(&namespace).await.unwrap(),
            ));
        }
        let response = request.await.unwrap();
        assert_eq!(response.body["durable"], "committed");
        assert_eq!(
            response.status,
            if live { 200 } else { 503 },
            "{}",
            response.body
        );
        assert_eq!(response.body["recovery_cleanup_authorized"], live);
        assert_eq!(
            response.body["live"],
            if live { "applied" } else { "unconfirmed" }
        );
        assert!(
            db.get_proxy_for_write(&namespace, "live")
                .await
                .unwrap()
                .is_none()
        );
    }

    for replacement in [false, true] {
        let namespace = format!("deployment-cancel-{}", uuid::Uuid::new_v4());
        let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
        let mut document = json!({
            "openapi": "3.0.3", "info": {"title": "Cancel", "version": "1"},
            "paths": {"/cancel": {"get": {"responses": {"200": {"description": "OK"}}}}},
            "x-ferrum-proxy": {"id": "cancel", "listen_path": "/cancel",
                "backend_host": "backend.example.com", "backend_port": 8080}
        });
        let imported = send_ns(
            Method::POST,
            &base,
            "/api-specs",
            &admin_token(),
            None,
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(imported.status, 201, "{}", imported.body);
        let spec_id = imported.body["id"].as_str().unwrap();
        let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
        let pause = Arc::new(ConditionalRestoreTestPause::default());
        set_conditional_restore_pause(&namespace, Some(pause.clone()));
        let path = if replacement {
            format!("/api-specs/{spec_id}?conditional=true")
        } else {
            "/proxies/cancel?conditional=true&cleanup_orphaned_upstream=false".to_string()
        };
        document["info"]["description"] = json!("cancellation completed");
        let method = if replacement {
            Method::PUT
        } else {
            Method::DELETE
        };
        let request = tokio::spawn({
            let namespace = namespace.clone();
            let base = base.clone();
            let token = original.etag.clone();
            let path = path.clone();
            let document = document.clone();
            let method = method.clone();
            async move {
                send_ns(
                    method,
                    &base,
                    &path,
                    &admin_token(),
                    token.as_deref(),
                    replacement.then_some(&document),
                    &namespace,
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(10), pause.entered.notified())
            .await
            .unwrap();
        request.abort();
        assert!(matches!(request.await, Err(error) if error.is_cancelled()));
        pause.resume.notify_one();
        set_conditional_restore_pause(&namespace, None);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let settled = if replacement {
                    db.get_api_spec(&namespace, spec_id)
                        .await
                        .unwrap()
                        .is_some_and(|s| s.description.as_deref() == Some("cancellation completed"))
                } else {
                    db.get_proxy_for_write(&namespace, "cancel")
                        .await
                        .unwrap()
                        .is_none()
                };
                if settled {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let replay = send_ns(
            method,
            &base,
            &path,
            &admin_token(),
            original.etag.as_deref(),
            replacement.then_some(&document),
            &namespace,
        )
        .await;
        assert_eq!(replay.status, 412, "{}", replay.body);
        assert_eq!(replay.body["recovery_cleanup_authorized"], false);
    }
}

/// A competing writer cannot enter the dependency graph after comparison and
/// before commit. An unrelated namespace remains independent where supported.
async fn assert_deployment_concurrent_writer_fences(db: Arc<dyn DatabaseBackend>) {
    use ferrum_edge::config::batch_atomicity::{
        ConditionalRestoreTestPause, set_conditional_restore_pause,
    };
    use std::time::Duration;

    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    for replacement in [false, true] {
        let namespace = format!("deployment-fence-{}", uuid::Uuid::new_v4());
        let mut document = json!({
            "openapi": "3.0.3", "info": {"title": "Fence", "version": "1"},
            "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
            "x-ferrum-proxy": {"id": "fenced", "listen_path": "/fenced",
                "backend_host": "backend.example.com", "backend_port": 8080},
            "x-ferrum-upstream": {"id": "generated-upstream", "targets": [
                {"host": "backend.example.com", "port": 8080}
            ]}
        });
        let imported = send_ns(
            Method::POST,
            &base,
            "/api-specs",
            &admin_token(),
            None,
            Some(&document),
            &namespace,
        )
        .await;
        assert_eq!(imported.status, 201, "{}", imported.body);
        let spec_id = imported.body["id"].as_str().unwrap();
        let unrelated: ferrum_edge::config::types::Proxy = serde_json::from_value(json!({
            "namespace": namespace, "id": "unrelated", "listen_path": "/unrelated",
            "backend_host": "unrelated.example.com", "backend_port": 8080
        }))
        .unwrap();
        db.create_proxy(&unrelated).await.unwrap();
        let snapshot = get_ns(&base, "/deployment-snapshot", &namespace).await;
        document["x-ferrum-proxy"]["hosts"] = json!(["replacement.example"]);
        let pause = Arc::new(ConditionalRestoreTestPause::default());
        set_conditional_restore_pause(&namespace, Some(pause.clone()));
        let request = tokio::spawn({
            let base = base.clone();
            let namespace = namespace.clone();
            let token = snapshot.etag.clone();
            let path = if replacement {
                format!("/api-specs/{spec_id}?conditional=true")
            } else {
                "/proxies/fenced?conditional=true&cleanup_orphaned_upstream=false".to_string()
            };
            async move {
                send_ns(
                    if replacement {
                        Method::PUT
                    } else {
                        Method::DELETE
                    },
                    &base,
                    &path,
                    &admin_token(),
                    token.as_deref(),
                    replacement.then_some(&document),
                    &namespace,
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(10), pause.entered.notified())
            .await
            .unwrap();
        let mut writer = tokio::spawn({
            let db = db.clone();
            let mut changed = unrelated;
            changed.hosts = vec!["operator.example".to_string()];
            async move { db.update_proxy(&changed).await }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut writer)
                .await
                .is_err(),
            "a writer crossed the comparison/commit admission fence"
        );
        pause.resume.notify_one();
        set_conditional_restore_pause(&namespace, None);
        let response = request.await.unwrap();
        assert_eq!(response.status, 200, "{}", response.body);
        assert_eq!(response.body["recovery_cleanup_authorized"], false);
        assert!(writer.await.unwrap().unwrap());
        assert_eq!(
            db.get_proxy_for_write(&namespace, "unrelated")
                .await
                .unwrap()
                .unwrap()
                .hosts,
            vec!["operator.example".to_string()]
        );
        assert_eq!(
            db.get_upstream(&namespace, "generated-upstream")
                .await
                .unwrap()
                .is_some(),
            replacement
        );
    }
}

/// Run on SQLite, PostgreSQL, MySQL and replica-set MongoDB, both with only
/// generated associations and with a hand-added association carrying raw metadata.
async fn assert_plugin_only_replacement_preserves_proxy(
    db: &dyn DatabaseBackend,
    base: &str,
    namespace: &str,
    spec_id: &str,
    document: &mut Value,
    hand_added: bool,
) {
    let proxy_id = document["x-ferrum-proxy"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let plugin_id = document["x-ferrum-plugins"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let proxy_path = format!("/proxies/{proxy_id}");
    let plugin_path = format!("/plugins/config/{plugin_id}");
    let proxy_before = get_ns(base, &proxy_path, namespace).await;
    let plugin_before = get_ns(base, &plugin_path, namespace).await;
    let stored_before = db.load_deployment_snapshot(namespace).await.unwrap();
    let original = get_ns(base, "/deployment-snapshot", namespace).await;
    assert_eq!(original.status, 200, "{}", original.body);
    assert_eq!(proxy_before.status, 200, "{}", proxy_before.body);
    assert_eq!(plugin_before.status, 200, "{}", plugin_before.body);
    assert_eq!(
        proxy_before.body["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["plugin_config_id"] == "hand-added"),
        hand_added
    );
    assert!(proxy_before.etag.is_some());
    assert!(plugin_before.etag.is_some());

    // Keep all IDs and proxy fields identical; only the plugin body changes.
    document["x-ferrum-plugins"][0]["config"] = json!({
        "allowed_origins": [format!("https://{}.example", uuid::Uuid::new_v4())]
    });
    let replace_path = format!("/api-specs/{spec_id}?conditional=true");
    let replaced = send_ns(
        Method::PUT,
        base,
        &replace_path,
        &admin_token(),
        original.etag.as_deref(),
        Some(&*document),
        namespace,
    )
    .await;
    assert_eq!(replaced.status, 200, "{}", replaced.body);
    assert_eq!(replaced.body["durable"], "committed");
    assert_eq!(replaced.body["recovery_cleanup_authorized"], false);
    let proxy_after = get_ns(base, &proxy_path, namespace).await;
    let plugin_after = get_ns(base, &plugin_path, namespace).await;
    assert_eq!(proxy_after.body, proxy_before.body);
    assert_eq!(proxy_after.etag, proxy_before.etag);
    assert_eq!(
        proxy_after.body["updated_at"],
        proxy_before.body["updated_at"]
    );
    assert_eq!(
        plugin_after.body["config"],
        document["x-ferrum-plugins"][0]["config"]
    );
    assert_ne!(plugin_after.body["config"], plugin_before.body["config"]);
    assert_ne!(plugin_after.etag, plugin_before.etag);
    let stored_after = db.load_deployment_snapshot(namespace).await.unwrap();
    // SQL captures every column; Mongo includes complete, ordered BSON bytes.
    assert_eq!(stored_before.stored["proxies"].as_array().unwrap().len(), 1);
    assert_eq!(
        stored_after.stored["proxies"],
        stored_before.stored["proxies"]
    );
    assert_eq!(
        stored_after.stored.get("proxy_plugins"),
        stored_before.stored.get("proxy_plugins")
    );
    for row in stored_before.stored["plugin_configs"].as_array().unwrap() {
        if row["id"]["value"] == plugin_id {
            let after = stored_after.stored["plugin_configs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"]["value"] == plugin_id)
                .unwrap();
            for (column, value) in row.as_object().unwrap() {
                if column.starts_with("deployment_future_") || column == "created_at" {
                    assert_eq!(&after[column], value, "changed stored column {column}");
                }
            }
        }
    }
    let fresh = get_ns(base, "/deployment-snapshot", namespace).await;
    assert_ne!(fresh.etag, original.etag);
    let replay = send_ns(
        Method::PUT,
        base,
        &replace_path,
        &admin_token(),
        original.etag.as_deref(),
        Some(&*document),
        namespace,
    )
    .await;
    assert_eq!(replay.status, 412, "{}", replay.body);
    assert_eq!(
        get_ns(base, "/deployment-snapshot", namespace).await.etag,
        fresh.etag
    );
}

async fn add_hand_added_deployment_association(base: &str, namespace: &str, proxy_id: &str) {
    let created = send_ns(
        Method::POST,
        base,
        "/plugins/config",
        &admin_token(),
        None,
        Some(&json!({
            "id": "hand-added", "plugin_name": "cors", "scope": "proxy_group",
            "config": {"allowed_origins": ["https://hand-added.example"]}
        })),
        namespace,
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.body);
    let path = format!("/proxies/{proxy_id}");
    let mut target = get_ns(base, &path, namespace).await.body;
    target["plugins"]
        .as_array_mut()
        .unwrap()
        .push(json!({"plugin_config_id": "hand-added"}));
    let updated = send_ns(
        Method::PUT,
        base,
        &path,
        &admin_token(),
        None,
        Some(&target),
        namespace,
    )
    .await;
    assert_eq!(updated.status, 200, "{}", updated.body);
}

/// The replica-set bulk writes reserve their change sequences in one step. The
/// records must still be one per resource, in write order, on consecutive
/// sequences that end at the counter, so the next write continues after them.
async fn assert_mongo_bulk_change_records(db: &dyn DatabaseBackend, raw: &mongodb::Database) {
    use futures_util::TryStreamExt;
    use mongodb::bson::{Document, doc};

    let mode = ferrum_edge::config::db_backend::BatchConfigWriteMode::Admission;
    let namespace = format!("bulk-changes-{}", uuid::Uuid::new_v4().simple());
    let ids: Vec<String> = (0..25)
        .rev()
        .map(|index| format!("up-{index:02}"))
        .collect();
    let upstreams: Vec<ferrum_edge::config::types::Upstream> = ids
        .iter()
        .map(|id| {
            serde_json::from_value(json!({
                "id": id,
                "namespace": &namespace,
                "targets": [{"host": "backend.example.com", "port": 8080}]
            }))
            .unwrap()
        })
        .collect();
    // This database belongs to the test, so nothing else moves the counter.
    let counters = raw.collection::<Document>("config_change_counters");
    let counter = || async {
        counters
            .find_one(doc! { "_id": "global" })
            .await
            .unwrap()
            .expect("change counter")
            .get_i64("sequence")
            .unwrap()
    };
    let before = counter().await;
    assert_eq!(
        db.batch_create_upstreams(&upstreams, &mode).await.unwrap(),
        ids.len()
    );
    db.delete_all_resources(&namespace, &mode).await.unwrap();

    let records: Vec<Document> = raw
        .collection::<Document>("config_changes")
        .find(doc! { "namespace": &namespace })
        .sort(doc! { "sequence": 1 })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let logged = |records: &[Document]| -> Vec<(String, String)> {
        records
            .iter()
            .map(|record| {
                assert_eq!(record.get_str("resource_type").unwrap(), "upstream");
                (
                    record.get_str("operation").unwrap().to_string(),
                    record.get_str("resource_id").unwrap().to_string(),
                )
            })
            .collect()
    };
    assert_eq!(records.len(), 2 * ids.len());
    let (created, deleted) = records.split_at(ids.len());
    let expected: Vec<_> = ids
        .iter()
        .map(|id| ("upsert".to_string(), id.clone()))
        .collect();
    assert_eq!(logged(created), expected);
    let mut tombstones = logged(deleted);
    tombstones.sort();
    let mut expected: Vec<_> = ids
        .iter()
        .map(|id| ("delete".to_string(), id.clone()))
        .collect();
    expected.sort();
    assert_eq!(tombstones, expected);

    let sequences: Vec<i64> = records
        .iter()
        .map(|record| record.get_i64("sequence").unwrap())
        .collect();
    // The first record comes after every sequence a poller can already hold,
    // and the last one is the counter.
    let expected: Vec<i64> = (before + 1..=before + 2 * ids.len() as i64).collect();
    assert_eq!(sequences, expected);
    assert_eq!(counter().await, *expected.last().unwrap());
}

/// MongoDB can retain a spec after a partial/out-of-band proxy deletion. SQL's
/// baseline foreign keys cascade that spec, so exercise the actual orphan here.
async fn assert_mongo_orphaned_spec_refused(db: Arc<dyn DatabaseBackend>, raw: &mongodb::Database) {
    use ferrum_edge::config::types::Consumer;
    use mongodb::bson::{Document, doc};

    let namespace = format!("deployment-orphan-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let mut document = json!({
        "openapi": "3.0.3", "info": {"title": "Orphan", "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "orphan", "listen_path": "/orphan",
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-upstream": {"id": "orphan-upstream", "name": "orphan-upstream",
            "targets": [{"host": "backend.example.com", "port": 8080}]},
        "x-ferrum-plugins": [{"id": "orphan-plugin", "plugin_name": "cors",
            "config": {"allowed_origins": ["https://original.example"]}}]
    });
    let imported = send_ns(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let spec_id = imported.body["id"].as_str().unwrap();
    let unrelated = send_ns(
        Method::POST,
        &base,
        "/proxies",
        &admin_token(),
        None,
        Some(&json!({"id": "unrelated", "listen_path": "/unrelated",
            "backend_host": "unrelated.example.com", "backend_port": 8080,
            "labels": {"future-owner-metadata": "retained"}})),
        &namespace,
    )
    .await;
    assert_eq!(unrelated.status, 201, "{}", unrelated.body);
    let consumer: Consumer = serde_json::from_value(json!({
        "namespace": namespace, "id": "historical", "username": "historical",
        "credentials": {"custom": [{"legacy": "  orphan-canary  ",
            "future": {"preserve": true}}]},
        "created_at": "2000-01-01T00:00:00Z", "updated_at": "2001-01-01T00:00:00Z"
    }))
    .unwrap();
    db.create_consumer(&consumer).await.unwrap();
    let trust = deployment_trust_record(&namespace);
    db.create_gateway_trust_bundle(&trust).await.unwrap();

    // Delete only the raw proxy document, leaving its persisted spec, generated
    // plugin and upstream intact. Do not use CRUD's complete deployment cascade.
    let deleted = raw
        .collection::<Document>("proxies")
        .delete_one(doc! { "_id": format!("{namespace}:orphan") })
        .await
        .unwrap();
    assert_eq!(deleted.deleted_count, 1);
    assert!(
        db.get_proxy_for_write(&namespace, "orphan")
            .await
            .unwrap()
            .is_none()
    );
    let stored_before = db.load_deployment_snapshot(&namespace).await.unwrap();
    assert_eq!(stored_before.snapshot().api_specs.len(), 1);
    assert_eq!(stored_before.snapshot().api_specs[0].id, spec_id);
    assert_eq!(stored_before.snapshot().api_specs[0].proxy_id, "orphan");
    assert_eq!(stored_before.snapshot().config.proxies.len(), 1);
    assert_eq!(stored_before.snapshot().config.proxies[0].id, "unrelated");
    assert_eq!(stored_before.snapshot().config.plugin_configs.len(), 1);
    assert_eq!(stored_before.snapshot().config.upstreams.len(), 1);
    let evidence_before = stored_before.representation().unwrap();

    // Coherent, decodable original authority may describe an invalid graph.
    // It authorizes comparison, not recreation of the missing dependency.
    let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(original.status, 200);
    assert!(original.etag.is_some());
    assert!(original.body["evidence"] == evidence_before);
    assert!(
        original.body["namespace_etag"].as_str() == original.etag.as_deref(),
        "snapshot must return the original authority in both places"
    );
    let sequence_before = db.latest_change_sequence(&namespace).await.unwrap();
    let read_changes = || async {
        let mut rows = Vec::new();
        for name in ["config_changes", "config_change_counters"] {
            let filter = if name == "config_changes" {
                doc! { "namespace": &namespace }
            } else {
                doc! {}
            };
            let mut cursor = raw
                .collection::<Document>(name)
                .find(filter)
                .sort(doc! { "_id": 1 })
                .await
                .unwrap();
            while cursor.advance().await.unwrap() {
                let row = cursor.deserialize_current().unwrap();
                let bytes = mongodb::bson::to_vec(&row).unwrap();
                rows.push((name, bytes));
            }
        }
        rows
    };
    let changes_before = read_changes().await;
    document["info"]["description"] = json!("replacement must not persist");
    document["x-ferrum-upstream"]["targets"][0]["host"] = json!("replacement.example.com");
    document["x-ferrum-plugins"][0]["config"]["allowed_origins"] =
        json!(["https://replacement.example"]);

    // Repeated conditional attempts retain the exact original token. The
    // ordinary PUT retains its existing redacted 500 contract for this state.
    for conditional in [true, false, true] {
        let path = if conditional {
            format!("/api-specs/{spec_id}?conditional=true")
        } else {
            format!("/api-specs/{spec_id}")
        };
        let result = send_ns(
            Method::PUT,
            &base,
            &path,
            &admin_token(),
            if conditional {
                original.etag.as_deref()
            } else {
                None
            },
            Some(&document),
            &namespace,
        )
        .await;
        if conditional {
            assert_eq!(result.status, 409, "{}", result.body);
            assert_eq!(result.body["durable"], "not_committed");
            assert_eq!(result.body["live"], "unconfirmed");
            assert_eq!(result.body["recovery_cleanup_authorized"], false);
        } else {
            assert_eq!(result.status, 500);
            assert_eq!(result.body, json!({"error": "Internal server error"}));
        }
        assert!(!result.body.to_string().contains("orphan-canary"));
        let unchanged = get_ns(&base, "/deployment-snapshot", &namespace).await;
        assert_eq!(unchanged.status, 200);
        assert!(
            unchanged.etag == original.etag,
            "original authority changed"
        );
        assert!(
            unchanged.body == original.body,
            "orphan refusal changed complete typed/raw deployment evidence"
        );
        let stored_after = db.load_deployment_snapshot(&namespace).await.unwrap();
        assert!(
            stored_after.representation().unwrap() == evidence_before,
            "orphan refusal changed persisted resources or identity indexes"
        );
        assert_eq!(
            db.latest_change_sequence(&namespace).await.unwrap(),
            sequence_before
        );
        assert!(
            read_changes().await == changes_before,
            "orphan refusal changed durable change rows or counters"
        );
    }
}

async fn assert_mongo_deployment_raw_preservation(
    db: Arc<dyn DatabaseBackend>,
    raw: &mongodb::Database,
) {
    use mongodb::bson::{Document, doc};

    let namespace = format!("deployment-raw-{}", uuid::Uuid::new_v4());
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let mut document = json!({
        "openapi": "3.0.3", "info": {"title": "Raw", "version": "1"},
        "paths": {"/raw": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "raw", "listen_path": "/raw",
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-plugins": [{"id": "raw-generated", "plugin_name": "cors",
            "config": {"allowed_origins": ["https://original.example"]}}]
    });
    let imported = send_ns(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let spec_id = imported.body["id"].as_str().unwrap();
    let proxies = raw.collection::<Document>("proxies");
    proxies
        .update_one(
            doc! { "_id": format!("{namespace}:raw") },
            doc! { "$set": { "plugins.0.future_metadata": {
                "owner": "retained", "nested": [1, "opaque"],
            } } },
        )
        .await
        .unwrap();
    assert_plugin_only_replacement_preserves_proxy(
        db.as_ref(),
        &base,
        &namespace,
        spec_id,
        &mut document,
        false,
    )
    .await;
    add_hand_added_deployment_association(&base, &namespace, "raw").await;
    proxies
        .update_one(
            doc! { "_id": format!("{namespace}:raw") },
            doc! { "$set": {
                "plugins.0.future_metadata": { "owner": "generated", "nested": [1, "opaque"] },
                "plugins.1.future_metadata": { "owner": "hand-added", "nested": [2, "opaque"] },
                "created_at": "2000-01-01T00:00:00Z",
                "updated_at": "2001-01-01T00:00:00Z",
            } },
        )
        .await
        .unwrap();
    assert_plugin_only_replacement_preserves_proxy(
        db.as_ref(),
        &base,
        &namespace,
        spec_id,
        &mut document,
        true,
    )
    .await;
    let association_before = proxies
        .find_one(doc! { "_id": format!("{namespace}:raw") })
        .await
        .unwrap()
        .unwrap()
        .get_array("plugins")
        .unwrap()
        .clone();
    let consumers = raw.collection::<Document>("consumers");
    consumers
        .insert_one(doc! {
            "_id": format!("{namespace}:historical"), "namespace": &namespace,
            "id": "historical", "username": "historical", "custom_id": " \t ",
            "credentials": { "custom": [{ "secret": " historical-canary ",
                "future": { "preserve": true } }] },
            "created_at": "2000-01-01T00:00:00Z", "updated_at": "2001-01-01T00:00:00Z",
        })
        .await
        .unwrap();
    let historical = consumers
        .find_one(doc! { "_id": format!("{namespace}:historical") })
        .await
        .unwrap()
        .unwrap();
    let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(original.status, 200, "{}", original.body);
    // Unknown association fields participate even without a change-log row.
    proxies
        .update_one(
            doc! { "_id": format!("{namespace}:raw") },
            doc! { "$set": { "plugins.0.future_metadata.owner": "operator" } },
        )
        .await
        .unwrap();
    let remove_path = "/proxies/raw?conditional=true&cleanup_orphaned_upstream=false";
    let replace_path = format!("/api-specs/{spec_id}?conditional=true");
    for (method, path, body) in [
        (Method::DELETE, remove_path, None),
        (Method::PUT, replace_path.as_str(), Some(&document)),
    ] {
        let stale = send_ns(
            method,
            &base,
            path,
            &admin_token(),
            original.etag.as_deref(),
            body,
            &namespace,
        )
        .await;
        assert_eq!(stale.status, 412, "{}", stale.body);
    }
    proxies
        .update_one(
            doc! { "_id": format!("{namespace}:raw") },
            doc! { "$set": { "plugins": &association_before } },
        )
        .await
        .unwrap();
    let exact = get_ns(&base, "/deployment-snapshot", &namespace).await;
    document["x-ferrum-proxy"]["backend_host"] = json!("replacement.example.com");
    let replaced = send_ns(
        Method::PUT,
        &base,
        &replace_path,
        &admin_token(),
        exact.etag.as_deref(),
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(replaced.status, 200, "{}", replaced.body);
    assert!(!replaced.body.to_string().contains("historical-canary"));
    assert_eq!(
        proxies
            .find_one(doc! { "_id": format!("{namespace}:raw") })
            .await
            .unwrap()
            .unwrap()
            .get_array("plugins")
            .unwrap(),
        &association_before
    );
    assert!(
        consumers
            .find_one(doc! { "_id": format!("{namespace}:historical") })
            .await
            .unwrap()
            .unwrap()
            == historical,
        "stored credential preservation mismatch"
    );

    // A schema-rejected resource field refuses authority rather than being
    // projected away, and does not erase the original stored representation.
    // The document cannot be decoded, so the answer names it.
    consumers
        .update_one(
            doc! { "_id": format!("{namespace}:historical") },
            doc! { "$set": { "future_resource_field": "preserve" } },
        )
        .await
        .unwrap();
    let refused = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(refused.status, 500, "{}", refused.body);
    assert_eq!(
        refused.body,
        deployment_data_integrity_body("consumer", Some("historical"), "not_started")
    );
    assert_eq!(refused.etag, None);
    assert_eq!(
        consumers
            .find_one(doc! { "_id": format!("{namespace}:historical") })
            .await
            .unwrap()
            .unwrap()
            .get_str("future_resource_field"),
        Ok("preserve")
    );
    consumers
        .update_one(
            doc! { "_id": format!("{namespace}:historical") },
            doc! { "$unset": { "future_resource_field": "" } },
        )
        .await
        .unwrap();

    // Reject security audit only for this fixture's namespace. A bad fallback
    // path then proves that neither read disclosure nor mutation is admitted.
    let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
    raw.run_command(doc! {
        "collMod": "audit_events",
        "validator": { "namespace": { "$ne": &namespace } },
        "validationLevel": "strict", "validationAction": "error",
    })
    .await
    .unwrap();
    let fallback = tempfile::NamedTempFile::new().unwrap();
    let mut state = admin_state(db.clone(), JWT_SECRET);
    state.admin_audit_fallback_dir = Some(fallback.path().to_path_buf());
    let (denied_base, _denied_shutdown) = start_admin(state).await;
    assert_eq!(
        get_ns(&denied_base, "/deployment-snapshot", &namespace)
            .await
            .status,
        503
    );
    for (method, path, body) in [
        (Method::DELETE, remove_path, None),
        (Method::PUT, replace_path.as_str(), Some(&document)),
    ] {
        let denied = send_ns(
            method,
            &denied_base,
            path,
            &admin_token(),
            original.etag.as_deref(),
            body,
            &namespace,
        )
        .await;
        assert_eq!(denied.status, 503, "{}", denied.body);
        assert_eq!(denied.body["recovery_cleanup_authorized"], false);
        assert_eq!(denied.body["durable"], "not_started");
        assert!(!denied.body.to_string().contains("historical-canary"));
    }
    raw.run_command(doc! { "collMod": "audit_events", "validator": {} })
        .await
        .unwrap();
    assert_eq!(
        get_ns(&base, "/deployment-snapshot", &namespace).await.etag,
        original.etag
    );
    // Audit rejection after a proven commit and local application still
    // denies successful cleanup. The admitted intent itself remains durable.
    raw.run_command(doc! {
        "collMod": "audit_events",
        "validator": { "$or": [
            { "namespace": { "$ne": &namespace } },
            { "diff": { "$regex": r#""phase":"admitted""# } },
        ] },
        "validationLevel": "strict", "validationAction": "error",
    })
    .await
    .unwrap();
    let apply = Arc::new(
        ferrum_edge::config::runtime_config_apply::RuntimeConfigApply::with_timeout_at_epoch(
            namespace.clone(),
            db.config_topology_epoch(),
            0,
            std::time::Duration::from_secs(5),
        ),
    );
    let mut state = admin_state(db.clone(), JWT_SECRET);
    state.admin_audit_fallback_dir = Some(fallback.path().to_path_buf());
    state.runtime_config_apply = Some(apply.clone().into());
    let (final_base, _final_shutdown) = start_admin(state).await;
    let request = tokio::spawn({
        let namespace = namespace.clone();
        let token = original.etag.clone();
        async move {
            send_ns(
                Method::DELETE,
                &final_base,
                remove_path,
                &admin_token(),
                token.as_deref(),
                None,
                &namespace,
            )
            .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while apply.wake_signal().signals_total() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    apply.record_accepted_cursor(
        ferrum_edge::config::runtime_config_apply::LiveApplyCursor::new(
            db.config_topology_epoch(),
            db.latest_change_sequence(&namespace).await.unwrap(),
        ),
    );
    let removed = request.await.unwrap();
    assert_eq!(removed.status, 503, "{}", removed.body);
    assert_eq!(removed.body["durable"], "committed");
    assert_eq!(removed.body["live"], "unconfirmed");
    assert_eq!(removed.body["recovery_cleanup_authorized"], false);
    raw.run_command(doc! { "collMod": "audit_events", "validator": {} })
        .await
        .unwrap();
    assert!(
        db.get_proxy_for_write(&namespace, "raw")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        consumers
            .find_one(doc! { "_id": format!("{namespace}:historical") })
            .await
            .unwrap()
            .unwrap()
            == historical,
        "stored credential preservation mismatch"
    );
}

/// Probe admission reads without exposing the graph or driver error text.
async fn assert_postgres_fixture_policy_graph_read(db: &DatabaseStore, namespace: &str) {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        db.load_namespace_policy_graph(namespace),
    )
    .await;
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            let sqlx_error = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<sqlx::Error>());
            let category = match sqlx_error {
                Some(sqlx::Error::Database(_)) => "database",
                Some(sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_)) => "decode",
                Some(sqlx::Error::AnyDriverError(_)) => "any_driver_mapping",
                Some(sqlx::Error::Io(_)) => "io",
                Some(sqlx::Error::Tls(_)) => "tls",
                Some(sqlx::Error::Protocol(_)) => "protocol",
                Some(sqlx::Error::PoolTimedOut) => "pool_timeout",
                Some(sqlx::Error::PoolClosed) => "pool_closed",
                Some(sqlx::Error::WorkerCrashed) => "worker_crashed",
                Some(_) => "sqlx_other",
                None => "non_sqlx",
            };
            let sqlstate = sqlx_error
                .and_then(sqlx::Error::as_database_error)
                .and_then(|error| error.code())
                .filter(|code| {
                    code.len() == 5
                        && code
                            .bytes()
                            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
                });
            panic!(
                "operation=load_namespace_policy_graph category={category} sqlstate={}",
                sqlstate.as_deref().unwrap_or("unavailable")
            );
        }
        Err(_) => {
            panic!("operation=load_namespace_policy_graph category=timeout sqlstate=unavailable")
        }
    }
}

/// PostgreSQL must see the native parameter types supplied through SQLx Any.
/// Casting only pg_typeof's result cannot hide reversed typed-NULL bindings.
async fn assert_postgres_any_float_null_parameter_types(pool: &sqlx::AnyPool) {
    use sqlx::Row;

    let row = sqlx::query(
        "SELECT pg_typeof($1)::text AS real_type, $1 IS NULL AS real_is_null, \
         pg_typeof($2)::text AS double_type, $2 IS NULL AS double_is_null",
    )
    .bind(Option::<f32>::None)
    .bind(Option::<f64>::None)
    .fetch_one(pool)
    .await
    .unwrap();
    let real_type: String = row.try_get("real_type").unwrap();
    let real_is_null: bool = row.try_get("real_is_null").unwrap();
    let double_type: String = row.try_get("double_type").unwrap();
    let double_is_null: bool = row.try_get("double_is_null").unwrap();
    assert_eq!(real_type, "real");
    assert!(real_is_null);
    assert_eq!(double_type, "double precision");
    assert!(double_is_null);
}

/// Fixture-only extended schemas prove unknown SQL columns participate in
/// authority and survive selected replacement. This does not qualify online DDL.
async fn assert_sql_deployment_raw_preservation(
    db: Arc<DatabaseStore>,
    dialect: &str,
    db_url: &str,
) {
    use sqlx::any::AnyTypeInfoKind;
    use sqlx::{Row, ValueRef};

    let namespace = format!("deployment-sql-{}", uuid::Uuid::new_v4());
    let pool = db.pool();
    for table in ["proxies", "plugin_configs", "proxy_plugins"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE {table} ADD COLUMN deployment_future_metadata TEXT"
        )))
        .execute(&pool)
        .await
        .unwrap();
        let blob_type = if dialect == "postgres" {
            "BYTEA"
        } else {
            "BLOB"
        };
        let real_type = if dialect == "mysql" { "FLOAT" } else { "REAL" };
        for (column, sql_type) in [
            ("deployment_future_count", "BIGINT"),
            ("deployment_future_small", "SMALLINT"),
            ("deployment_future_integer", "INTEGER"),
            ("deployment_future_real", real_type),
            ("deployment_future_double", "DOUBLE PRECISION"),
            ("deployment_future_bytes", blob_type),
            ("deployment_future_null_small", "SMALLINT"),
            ("deployment_future_null_int", "INTEGER"),
            ("deployment_future_null_integer", "BIGINT"),
            ("deployment_future_null_real", real_type),
            ("deployment_future_null_double", "DOUBLE PRECISION"),
            ("deployment_future_null_text", "TEXT"),
            ("deployment_future_null_bytes", blob_type),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} ADD COLUMN {column} {sql_type}"
            )))
            .execute(&pool)
            .await
            .unwrap();
        }
        if dialect == "postgres" {
            for column in ["deployment_future_flag", "deployment_future_null_flag"] {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "ALTER TABLE {table} ADD COLUMN {column} BOOLEAN"
                )))
                .execute(&pool)
                .await
                .unwrap();
            }
        } else if dialect == "sqlite" {
            // SQLite can store text in an integer-affinity column. Decoding by
            // column type instead of runtime value type would fail this fixture.
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} ADD COLUMN deployment_future_dynamic BIGINT"
            )))
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    // Precondition reads have warmed SELECT * before the fixture's ALTERs.
    // Refresh cached statement metadata once, on the SAME durable database,
    // after every table is extended and before any raw authority is captured.
    drop(pool);
    db.reconnect(db_url)
        .await
        .unwrap_or_else(|_| panic!("SQL raw fixture reconnect failed"));
    let pool = db.pool();
    if dialect == "postgres" {
        assert_postgres_fixture_policy_graph_read(db.as_ref(), &namespace).await;
        assert_postgres_any_float_null_parameter_types(&pool).await;
    }
    let (base, _shutdown) = start_admin(admin_state(db.clone(), JWT_SECRET)).await;
    let mut document = json!({
        "openapi": "3.0.3", "info": {"title": "SQL", "version": "1"},
        "paths": {"/sql": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "sql", "listen_path": "/sql",
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-plugins": [{"id": "sql-generated", "plugin_name": "cors",
            "config": {"allowed_origins": ["https://original.example"]}}]
    });
    let imported = send_ns(
        Method::POST,
        &base,
        "/api-specs",
        &admin_token(),
        None,
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.body);
    let spec_id = imported.body["id"].as_str().unwrap();
    let placeholder = if dialect == "postgres" { "$1" } else { "?" };
    for table in ["proxies", "plugin_configs", "proxy_plugins"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET deployment_future_metadata = ' opaque-original ' \
             WHERE namespace = {placeholder}"
        )))
        .bind(&namespace)
        .execute(&pool)
        .await
        .unwrap();
    }
    for hand_added in [false, true] {
        if hand_added {
            add_hand_added_deployment_association(&base, &namespace, "sql").await;
        }
        let second = if dialect == "postgres" { "$2" } else { "?" };
        for table in ["proxies", "plugin_configs", "proxy_plugins"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET deployment_future_metadata = ' opaque-original ', \
                 deployment_future_count = 9007199254740993, deployment_future_small = -123, \
                 deployment_future_integer = 123456, deployment_future_real = 1.25, \
                 deployment_future_double = -0.125, deployment_future_bytes = {placeholder} \
                 WHERE namespace = {second}"
            )))
            .bind(vec![0u8, 255, 1, 128])
            .bind(&namespace)
            .execute(&pool)
            .await
            .unwrap();
            if dialect == "postgres" {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {table} SET deployment_future_flag = TRUE \
                     WHERE namespace = {placeholder}"
                )))
                .bind(&namespace)
                .execute(&pool)
                .await
                .unwrap();
            } else if dialect == "sqlite" {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {table} SET deployment_future_dynamic = '007opaque' \
                     WHERE namespace = {placeholder}"
                )))
                .bind(&namespace)
                .execute(&pool)
                .await
                .unwrap();
            }
        }
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE proxies SET hosts = ' [ ] ', created_at = '2000-01-01T00:00:00Z', \
             updated_at = '2001-01-01T00:00:00Z' WHERE namespace = {placeholder}"
        )))
        .bind(&namespace)
        .execute(&pool)
        .await
        .unwrap();
        let raw_before = db.load_deployment_snapshot(&namespace).await.unwrap();
        let proxy_row = &raw_before.stored["proxies"][0];
        assert_eq!(
            proxy_row["deployment_future_count"]["value"],
            9007199254740993i64
        );
        assert_eq!(proxy_row["deployment_future_small"]["value"], -123);
        assert_eq!(proxy_row["deployment_future_integer"]["value"], 123456);
        assert_eq!(
            proxy_row["deployment_future_bytes"]["value"],
            json!({
                "sha256": "edc81f7e4ee358fb91e94bd9bd74079c3dcba36f40f2c8a36e7ae0567afecc8f",
                "len": 4,
            })
        );
        for column in [
            "deployment_future_null_small",
            "deployment_future_null_int",
            "deployment_future_null_integer",
            "deployment_future_null_real",
            "deployment_future_null_double",
            "deployment_future_null_text",
            "deployment_future_null_bytes",
        ] {
            assert_eq!(proxy_row[column]["value"], Value::Null);
        }
        if dialect == "sqlite" {
            assert_eq!(proxy_row["deployment_future_dynamic"]["value"], "007opaque");
            assert_eq!(proxy_row["deployment_future_dynamic"]["value_type"], "TEXT");
        }
        if dialect == "postgres" {
            assert_eq!(proxy_row["deployment_future_flag"]["value"], true);
            assert_eq!(
                proxy_row["deployment_future_null_flag"]["value"],
                Value::Null
            );
            assert_eq!(
                proxy_row["deployment_future_small"]["column_type"],
                "SMALLINT"
            );
            assert_eq!(proxy_row["deployment_future_real"]["value_type"], "REAL");
            assert_eq!(
                proxy_row["deployment_future_real"]["value"]["bits"],
                1.25f32.to_bits()
            );
            assert_eq!(
                proxy_row["deployment_future_null_integer"]["column_type"],
                "BIGINT"
            );
            assert_eq!(
                proxy_row["deployment_future_null_bytes"]["column_type"],
                "BLOB"
            );
        }
        assert_plugin_only_replacement_preserves_proxy(
            db.as_ref(),
            &base,
            &namespace,
            spec_id,
            &mut document,
            hand_added,
        )
        .await;
    }
    let original = get_ns(&base, "/deployment-snapshot", &namespace).await;
    assert_eq!(original.status, 200, "{}", original.body);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE proxy_plugins SET deployment_future_metadata = 'operator' \
         WHERE namespace = {placeholder}"
    )))
    .bind(&namespace)
    .execute(&pool)
    .await
    .unwrap();
    let replace_path = format!("/api-specs/{spec_id}?conditional=true");
    for (method, path, body) in [
        (
            Method::DELETE,
            "/proxies/sql?conditional=true&cleanup_orphaned_upstream=false",
            None,
        ),
        (Method::PUT, replace_path.as_str(), Some(&document)),
    ] {
        let stale = send_ns(
            method,
            &base,
            path,
            &admin_token(),
            original.etag.as_deref(),
            body,
            &namespace,
        )
        .await;
        assert_eq!(stale.status, 412, "{}", stale.body);
    }
    let exact = get_ns(&base, "/deployment-snapshot", &namespace).await;
    document["x-ferrum-proxy"]["backend_host"] = json!("replacement.example.com");
    let replaced = send_ns(
        Method::PUT,
        &base,
        &replace_path,
        &admin_token(),
        exact.etag.as_deref(),
        Some(&document),
        &namespace,
    )
    .await;
    assert_eq!(replaced.status, 200, "{}", replaced.body);
    for (table, identity_columns, expected, expected_count, expected_ids) in [
        (
            "proxies",
            "id AS fixture_id",
            " opaque-original ",
            1,
            &["sql"][..],
        ),
        (
            "plugin_configs",
            "id AS fixture_id",
            " opaque-original ",
            2,
            &["hand-added", "sql-generated"][..],
        ),
        (
            "proxy_plugins",
            "proxy_id, plugin_config_id AS fixture_id",
            "operator",
            2,
            &["hand-added", "sql-generated"][..],
        ),
    ] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {identity_columns}, deployment_future_metadata FROM {table} \
             WHERE namespace = {placeholder}"
        )))
        .bind(&namespace)
        .fetch_all(&pool)
        .await
        .unwrap();
        let row_count = rows.len();
        assert_eq!(row_count, expected_count, "{table} row count");
        let expected_bytes = expected.as_bytes();
        let mut identities = Vec::new();
        for row in rows {
            let fixture_id: String = row.try_get("fixture_id").unwrap();
            identities.push(fixture_id);
            if table == "proxy_plugins" {
                let proxy_id: String = row.try_get("proxy_id").unwrap();
                assert_eq!(proxy_id, "sql");
            }
            let value = row.try_get_raw("deployment_future_metadata").unwrap();
            assert!(!value.is_null(), "{table} metadata unexpectedly NULL");
            let bytes = match value.type_info().kind() {
                AnyTypeInfoKind::Text => row
                    .try_get::<String, _>("deployment_future_metadata")
                    .unwrap()
                    .into_bytes(),
                AnyTypeInfoKind::Blob => row
                    .try_get::<Vec<u8>, _>("deployment_future_metadata")
                    .unwrap(),
                kind => panic!("{table} metadata has unexpected Any kind {kind:?}"),
            };
            assert_eq!(bytes, expected_bytes, "{table} metadata bytes");
        }
        identities.sort();
        let expected_ids: Vec<String> = expected_ids.iter().map(|id| (*id).to_string()).collect();
        assert_eq!(identities, expected_ids, "{table} row identities");
    }
}

/// forge-ops #569: plugin-config `PUT`/`DELETE` require `expected_proxy_ids`
/// and refuse, atomically with the write, to detach a referencing proxy the
/// caller did not account for.
fn assoc_proxy(id: &str, plugin_ids: &[&str]) -> Value {
    json!({
        "id": id,
        "listen_path": format!("/{id}"),
        "backend_scheme": "http",
        "backend_host": "10.0.0.1",
        "backend_port": 8080,
        "plugins": plugin_ids
            .iter()
            .map(|plugin_id| json!({"plugin_config_id": plugin_id}))
            .collect::<Vec<_>>(),
    })
}

fn group_plugin(id: &str, scope: &str, origin: &str) -> Value {
    json!({
        "id": id,
        "plugin_name": "cors",
        "scope": scope,
        "enabled": true,
        "config": {"allowed_origins": [origin]},
    })
}

fn referencing(body: &Value, plugin_id: &str) -> bool {
    body["plugins"]
        .as_array()
        .map(|plugins| {
            plugins
                .iter()
                .any(|entry| entry["plugin_config_id"] == plugin_id)
        })
        .unwrap_or(false)
}

#[tokio::test]
async fn plugin_delete_requires_and_enforces_expected_proxy_ids() {
    let (_dir, base, _shutdown) = serve().await;
    create(
        &base,
        "/plugins/config",
        group_plugin("pc-del", "proxy_group", "https://a.example"),
    )
    .await;
    create(&base, "/proxies", assoc_proxy("pa", &["pc-del"])).await;
    create(&base, "/proxies", assoc_proxy("pb", &["pc-del"])).await;

    // Absent parameter: 400, nothing deleted.
    let reply = send(
        Method::DELETE,
        &base,
        "/plugins/config/pc-del",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(reply.status, 400, "absent: {}", reply.body);
    assert_eq!(get(&base, "/plugins/config/pc-del").await.status, 200);

    // Malformed values: duplicate, empty entry, invalid id, repeated key.
    for query in [
        "expected_proxy_ids=pa,pa",
        "expected_proxy_ids=pa,,pb",
        "expected_proxy_ids=bad!id",
        "expected_proxy_ids=pa&expected_proxy_ids=pb",
    ] {
        let reply = send(
            Method::DELETE,
            &base,
            &format!("/plugins/config/pc-del?{query}"),
            &admin_token(),
            None,
            None,
        )
        .await;
        assert_eq!(reply.status, 400, "{query}: {}", reply.body);
    }

    // A referencing proxy outside the expected set: 412 naming it, state intact.
    let reply = send(
        Method::DELETE,
        &base,
        "/plugins/config/pc-del?expected_proxy_ids=pa",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(reply.status, 412, "incomplete: {}", reply.body);
    assert!(
        reply.body["error"].as_str().expect("error").contains("pb"),
        "names pb: {}",
        reply.body
    );
    assert_eq!(get(&base, "/plugins/config/pc-del").await.status, 200);
    assert!(referencing(&get(&base, "/proxies/pb").await.body, "pc-del"));

    // The complete set: delete lands and the associations are gone.
    let reply = send(
        Method::DELETE,
        &base,
        "/plugins/config/pc-del?expected_proxy_ids=pa,pb",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(reply.status, 204, "complete: {}", reply.body);
    assert_eq!(get(&base, "/plugins/config/pc-del").await.status, 404);
    assert!(!referencing(
        &get(&base, "/proxies/pa").await.body,
        "pc-del"
    ));

    // An explicitly empty expectation deletes an unreferenced config.
    create(
        &base,
        "/plugins/config",
        group_plugin("pc-lonely", "global", "https://a.example"),
    )
    .await;
    let reply = send(
        Method::DELETE,
        &base,
        "/plugins/config/pc-lonely?expected_proxy_ids=",
        &admin_token(),
        None,
        None,
    )
    .await;
    assert_eq!(reply.status, 204, "empty: {}", reply.body);
}

#[tokio::test]
async fn plugin_retarget_put_enforces_expected_proxy_ids() {
    let (_dir, base, _shutdown) = serve().await;
    create(
        &base,
        "/plugins/config",
        group_plugin("pc-move", "proxy_group", "https://a.example"),
    )
    .await;
    create(&base, "/proxies", assoc_proxy("pa", &["pc-move"])).await;
    create(&base, "/proxies", assoc_proxy("pb", &["pc-move"])).await;

    let global = group_plugin("pc-move", "global", "https://a.example");
    // Absent parameter: 400 even though the body is valid.
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-move",
        &admin_token(),
        None,
        Some(&global),
    )
    .await;
    assert_eq!(reply.status, 400, "absent: {}", reply.body);

    // Retarget to global with an incomplete set: 412, scope unchanged.
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-move?expected_proxy_ids=pa",
        &admin_token(),
        None,
        Some(&global),
    )
    .await;
    assert_eq!(reply.status, 412, "incomplete: {}", reply.body);
    assert_eq!(
        get(&base, "/plugins/config/pc-move").await.body["scope"],
        "proxy_group"
    );

    // Complete set: retarget lands, both proxies detached.
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-move?expected_proxy_ids=pa,pb",
        &admin_token(),
        None,
        Some(&global),
    )
    .await;
    assert_eq!(reply.status, 200, "complete: {}", reply.body);
    assert!(!referencing(
        &get(&base, "/proxies/pb").await.body,
        "pc-move"
    ));

    // Re-home a proxy_group config onto pb: pa references it, pb is kept.
    create(
        &base,
        "/plugins/config",
        group_plugin("pc-home", "proxy_group", "https://a.example"),
    )
    .await;
    let reply = send(
        Method::PUT,
        &base,
        "/proxies/pa",
        &admin_token(),
        None,
        Some(&assoc_proxy("pa", &["pc-home"])),
    )
    .await;
    assert_eq!(reply.status, 200, "attach pa: {}", reply.body);
    let mut homed = group_plugin("pc-home", "proxy", "https://a.example");
    homed["proxy_id"] = json!("pb");
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-home?expected_proxy_ids=",
        &admin_token(),
        None,
        Some(&homed),
    )
    .await;
    assert_eq!(reply.status, 412, "pa unexpected: {}", reply.body);
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-home?expected_proxy_ids=pa",
        &admin_token(),
        None,
        Some(&homed),
    )
    .await;
    assert_eq!(reply.status, 200, "re-home: {}", reply.body);
    assert!(!referencing(
        &get(&base, "/proxies/pa").await.body,
        "pc-home"
    ));
    assert!(referencing(
        &get(&base, "/proxies/pb").await.body,
        "pc-home"
    ));

    // The kept target need not be listed: a same-target update with an
    // empty expectation succeeds while pb references the config.
    let mut tweaked = group_plugin("pc-home", "proxy", "https://b.example");
    tweaked["proxy_id"] = json!("pb");
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-home?expected_proxy_ids=",
        &admin_token(),
        None,
        Some(&tweaked),
    )
    .await;
    assert_eq!(reply.status, 200, "kept target: {}", reply.body);

    // The precondition is unconditional: a non-detaching proxy_group update
    // is still refused when a referencing proxy is not expected.
    create(
        &base,
        "/plugins/config",
        group_plugin("pc-group", "proxy_group", "https://a.example"),
    )
    .await;
    let reply = send(
        Method::PUT,
        &base,
        "/proxies/pa",
        &admin_token(),
        None,
        Some(&assoc_proxy("pa", &["pc-group"])),
    )
    .await;
    assert_eq!(reply.status, 200, "attach group: {}", reply.body);
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-group?expected_proxy_ids=",
        &admin_token(),
        None,
        Some(&group_plugin(
            "pc-group",
            "proxy_group",
            "https://b.example",
        )),
    )
    .await;
    assert_eq!(reply.status, 412, "group unconditional: {}", reply.body);
    let reply = send(
        Method::PUT,
        &base,
        "/plugins/config/pc-group?expected_proxy_ids=pa",
        &admin_token(),
        None,
        Some(&group_plugin(
            "pc-group",
            "proxy_group",
            "https://b.example",
        )),
    )
    .await;
    assert_eq!(reply.status, 200, "group expected: {}", reply.body);
}

// ---------------------------------------------------------------------------
// Managed TLS and ACME certificate records (`/admin/tls/...`)
// ---------------------------------------------------------------------------

/// A fresh self-signed CA certificate, as PEM.
fn tls_ca_pem() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ca key");
    let mut params =
        rcgen::CertificateParams::new(vec!["conditional-ca.test".to_string()]).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.self_signed(&key).expect("ca cert").pem()
}

/// A fresh self-signed leaf certificate and its private key, as PEM.
fn tls_leaf_pem() -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let params =
        rcgen::CertificateParams::new(vec!["api.example.com".to_string()]).expect("params");
    let cert = params.self_signed(&key).expect("leaf cert");
    (cert.pem(), key.serialize_pem())
}

fn assert_strong_tag(tag: &str) {
    assert!(
        tag.starts_with('"') && tag.ends_with('"') && !tag.starts_with("W/"),
        "the tag is a quoted strong entity-tag: {tag}"
    );
}

/// Run two conditional writes holding the same tag concurrently and return
/// their replies ordered `(winner, loser)`; exactly one must commit.
async fn race_conditional_writes(
    base: &str,
    method: Method,
    path: &str,
    tag: &str,
    first: &Value,
    second: &Value,
) -> (Reply, Reply) {
    let token = admin_token();
    let (a, b) = tokio::join!(
        send(method.clone(), base, path, &token, Some(tag), Some(first)),
        send(method, base, path, &token, Some(tag), Some(second)),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [200, 412],
        "exactly one of two conditional writers holding one tag commits: {} / {}",
        a.body,
        b.body
    );
    if a.status == 200 { (a, b) } else { (b, a) }
}

/// `ETag` / `If-Match` on the managed TLS and ACME certificate record writes
/// (Foundry's "two operators rotate one record" report). The TLS store is the
/// shared file store, not the configuration database, so the guard is the same
/// on every backend; this runs inside the required SQLite gate and the three
/// live-store gates so the database-mode reference fence on `DELETE` is
/// exercised on each of them too.
async fn assert_tls_record_conditional_writes(db: Arc<dyn DatabaseBackend>) {
    let (base, _shutdown) = start_admin(admin_state(db, JWT_SECRET)).await;
    let token = admin_token();
    let suffix = uuid::Uuid::new_v4().simple().to_string();

    // ---- Managed CA bundle ------------------------------------------------
    let id = format!("cond-ca-{suffix}");
    let path = format!("/admin/tls/ca-bundles/{id}");
    let created = send(
        Method::POST,
        &base,
        "/admin/tls/ca-bundles",
        &token,
        None,
        Some(&json!({"id": id, "name": id, "ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(created.status, 201, "seed CA bundle: {}", created.body);
    assert!(created.etag.is_none(), "write responses carry no tag");

    let opened_by_first = get(&base, &path).await;
    let opened_by_second = get(&base, &path).await;
    assert_eq!(opened_by_first.status, 200, "{}", opened_by_first.body);
    let opened_tag = opened_by_first.etag.expect("GET issues an ETag");
    assert_strong_tag(&opened_tag);
    assert_eq!(
        Some(opened_tag.clone()),
        opened_by_second.etag,
        "two reads of one record carry one tag"
    );

    // Two operators rotate the record from the same read: exactly one wins.
    let (winner, loser) = race_conditional_writes(
        &base,
        Method::PUT,
        &path,
        &opened_tag,
        &json!({"ca_bundle_pem": tls_ca_pem()}),
        &json!({"ca_bundle_pem": tls_ca_pem()}),
    )
    .await;
    assert_eq!(
        loser.body,
        json!({"error": format!(
            "managed TLS record '{id}' has changed since the supplied If-Match \
             entity-tag was issued; re-read it and reapply your changes"
        )}),
        "the 412 uses the shared envelope and names only the id"
    );
    let current = get(&base, &path).await;
    assert_eq!(
        current.body["fingerprint_sha256"], winner.body["fingerprint_sha256"],
        "the stored record is the winner's rotation, never the loser's"
    );
    let current_tag = current.etag.expect("GET issues an ETag");
    assert_ne!(current_tag, opened_tag, "a rotation changes the tag");

    // A stale DELETE is refused and removes nothing.
    let stale_delete = send(
        Method::DELETE,
        &base,
        &path,
        &token,
        Some(&opened_tag),
        None,
    )
    .await;
    assert_eq!(stale_delete.status, 412, "{}", stale_delete.body);
    assert_eq!(get(&base, &path).await.status, 200, "record survives");

    // Weak comparison never matches; a malformed header is never "absent".
    let weak = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some(&format!("W/{current_tag}")),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(weak.status, 412, "{}", weak.body);
    let malformed = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some("unquoted"),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(malformed.status, 400, "{}", malformed.body);
    assert_eq!(get(&base, &path).await.etag, Some(current_tag.clone()));

    // `*` requires only existence; a tag list matches when any member does.
    let any = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some("*"),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(any.status, 200, "{}", any.body);
    let listed_tag = get(&base, &path).await.etag.expect("tag");
    let listed = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some(&format!("\"not-it\", {listed_tag}")),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(listed.status, 200, "{}", listed.body);

    // `allow_overwrite: true` POST is the same guarded replacement.
    let overwrite_tag = get(&base, &path).await.etag.expect("tag");
    let stale_overwrite = send(
        Method::POST,
        &base,
        "/admin/tls/ca-bundles",
        &token,
        Some(&opened_tag),
        Some(
            &json!({"id": id, "name": id, "ca_bundle_pem": tls_ca_pem(), "allow_overwrite": true}),
        ),
    )
    .await;
    assert_eq!(stale_overwrite.status, 412, "{}", stale_overwrite.body);
    let fresh_overwrite = send(
        Method::POST,
        &base,
        "/admin/tls/ca-bundles",
        &token,
        Some(&overwrite_tag),
        Some(
            &json!({"id": id, "name": id, "ca_bundle_pem": tls_ca_pem(), "allow_overwrite": true}),
        ),
    )
    .await;
    assert_eq!(fresh_overwrite.status, 201, "{}", fresh_overwrite.body);

    // A conditional overwrite never turns into a create.
    let free_id = format!("cond-ca-free-{suffix}");
    let free = send(
        Method::POST,
        &base,
        "/admin/tls/ca-bundles",
        &token,
        Some("*"),
        Some(&json!({"id": free_id, "name": free_id, "ca_bundle_pem": tls_ca_pem(), "allow_overwrite": true})),
    )
    .await;
    assert_eq!(free.status, 412, "{}", free.body);
    assert_eq!(
        get(&base, &format!("/admin/tls/ca-bundles/{free_id}"))
            .await
            .status,
        404
    );

    // Absent precondition: unconditional, exactly as before.
    let unconditional = send(
        Method::PUT,
        &base,
        &path,
        &token,
        None,
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(unconditional.status, 200, "{}", unconditional.body);

    // A wildcard repeated or beside a list separator is malformed, never an
    // existence-only write, and the record is left unchanged.
    let unchanged_tag = get(&base, &path).await.etag.expect("tag");
    for wildcard in ["*, *", "*,", ",*"] {
        let refused = send(
            Method::PUT,
            &base,
            &path,
            &token,
            Some(wildcard),
            Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
        )
        .await;
        assert_eq!(refused.status, 400, "{wildcard:?}: {}", refused.body);
    }
    assert_eq!(get(&base, &path).await.etag, Some(unchanged_tag));

    // Every successful write invalidates earlier tags, even when it stores
    // exactly the same material: seed the PEM first, so the conditional write
    // below changes nothing but the record's revision and timestamp.
    let same_material = json!({"ca_bundle_pem": tls_ca_pem()});
    let seeded = send(
        Method::PUT,
        &base,
        &path,
        &token,
        None,
        Some(&same_material),
    )
    .await;
    assert_eq!(seeded.status, 200, "{}", seeded.body);
    let before_same = get(&base, &path).await;
    let before_fingerprint = before_same.body["fingerprint_sha256"].clone();
    let before_same = before_same.etag.expect("tag");
    let same_once = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some(&before_same),
        Some(&same_material),
    )
    .await;
    assert_eq!(same_once.status, 200, "{}", same_once.body);
    let after_same = get(&base, &path).await;
    assert_eq!(
        after_same.body["fingerprint_sha256"], before_fingerprint,
        "the material really is unchanged"
    );
    let after_same = after_same.etag.expect("tag");
    assert_ne!(after_same, before_same);
    let reused = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some(&before_same),
        Some(&same_material),
    )
    .await;
    assert_eq!(
        reused.status, 412,
        "a tag issued before a same-material write must not match: {}",
        reused.body
    );

    // A conditional DELETE with the current tag removes the record; a missing
    // record is 404 whatever the precondition says.
    let delete_tag = get(&base, &path).await.etag.expect("tag");
    let deleted = send(
        Method::DELETE,
        &base,
        &path,
        &token,
        Some(&delete_tag),
        None,
    )
    .await;
    assert_eq!(deleted.status, 200, "{}", deleted.body);
    let missing = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some(&delete_tag),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(missing.status, 404, "{}", missing.body);

    // Delete-and-recreate under another kind: a stale CA-bundle tag must not
    // mask the kind mismatch the typed routes document.
    let (cert_pem, key_pem) = tls_leaf_pem();
    let recreated = send(
        Method::POST,
        &base,
        "/admin/tls/certificates",
        &token,
        None,
        Some(&json!({"id": id, "name": id, "cert_pem": cert_pem, "key_pem": key_pem})),
    )
    .await;
    assert_eq!(recreated.status, 201, "{}", recreated.body);
    let cross_kind_overwrite = send(
        Method::POST,
        &base,
        "/admin/tls/ca-bundles",
        &token,
        Some(&delete_tag),
        Some(
            &json!({"id": id, "name": id, "ca_bundle_pem": tls_ca_pem(), "allow_overwrite": true}),
        ),
    )
    .await;
    assert_eq!(
        cross_kind_overwrite.status, 409,
        "cross-kind overwrite keeps its 409 under a stale tag: {}",
        cross_kind_overwrite.body
    );
    let cross_kind_put = send(
        Method::PUT,
        &base,
        &path,
        &token,
        Some(&delete_tag),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(cross_kind_put.status, 409, "{}", cross_kind_put.body);
    let cross_kind_delete = send(
        Method::DELETE,
        &base,
        &path,
        &token,
        Some(&delete_tag),
        None,
    )
    .await;
    assert_eq!(cross_kind_delete.status, 400, "{}", cross_kind_delete.body);
    // An existing id without `allow_overwrite` keeps its 409 too.
    let (other_cert_pem, other_key_pem) = tls_leaf_pem();
    let no_overwrite = send(
        Method::POST,
        &base,
        "/admin/tls/certificates",
        &token,
        Some(&delete_tag),
        Some(&json!({"id": id, "name": id, "cert_pem": other_cert_pem, "key_pem": other_key_pem})),
    )
    .await;
    assert_eq!(no_overwrite.status, 409, "{}", no_overwrite.body);
    let cert_cleanup = send(
        Method::DELETE,
        &base,
        &format!("/admin/tls/certificates/{id}"),
        &token,
        None,
        None,
    )
    .await;
    assert_eq!(cert_cleanup.status, 200, "{}", cert_cleanup.body);

    // ---- ACME certificate ---------------------------------------------------
    let acme_id = format!("cond-acme-{suffix}");
    let acme_path = format!("/admin/tls/acme/certificates/{acme_id}");
    let acme_body = |with_id: bool| {
        let (cert_pem, key_pem) = tls_leaf_pem();
        let mut body = json!({
            "domains": ["api.example.com"],
            "directory_url": "https://acme.example/directory",
            "cert_pem": cert_pem,
            "key_pem": key_pem,
        });
        if with_id {
            body["id"] = json!(acme_id);
        }
        body
    };
    let imported = send(
        Method::POST,
        &base,
        "/admin/tls/acme/certificates",
        &token,
        None,
        Some(&acme_body(true)),
    )
    .await;
    assert_eq!(
        imported.status, 201,
        "import ACME certificate: {}",
        imported.body
    );
    let acme_read = get(&base, &acme_path).await;
    assert_eq!(acme_read.status, 200, "{}", acme_read.body);
    let acme_tag = acme_read.etag.expect("GET issues an ETag");
    assert_strong_tag(&acme_tag);
    let (_winner, acme_loser) = race_conditional_writes(
        &base,
        Method::PUT,
        &acme_path,
        &acme_tag,
        &acme_body(false),
        &acme_body(false),
    )
    .await;
    assert_eq!(
        acme_loser.body,
        json!({"error": format!(
            "ACME certificate '{acme_id}' has changed since the supplied If-Match \
             entity-tag was issued; re-read it and reapply your changes"
        )})
    );
    let acme_stale_delete = send(
        Method::DELETE,
        &base,
        &acme_path,
        &token,
        Some(&acme_tag),
        None,
    )
    .await;
    assert_eq!(acme_stale_delete.status, 412, "{}", acme_stale_delete.body);
    let acme_current = get(&base, &acme_path).await.etag.expect("tag");
    let acme_deleted = send(
        Method::DELETE,
        &base,
        &acme_path,
        &token,
        Some(&acme_current),
        None,
    )
    .await;
    assert_eq!(acme_deleted.status, 200, "{}", acme_deleted.body);
    assert_eq!(get(&base, &acme_path).await.status, 404);
}

#[tokio::test]
async fn tls_record_conditional_writes_are_atomic_and_share_the_row_contract() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    assert_tls_record_conditional_writes(db).await;
}

/// A primary-key `operator` token reads the records (with the tag) but cannot
/// write them, and the role gate answers before any precondition. Viewer-key
/// tokens are capped at `viewer` and cannot read these records at all; the
/// handler still withholds the tag from them as on the row resources
/// (GHSA-crqx-mp2f-v8c8).
#[tokio::test]
async fn tls_record_operator_reads_carry_the_tag_but_writes_stay_admin_only() {
    let dir = TempDir::new().expect("tempdir");
    let db = make_store(&dir).await;
    let (base, _shutdown) = start_admin(admin_state(db, JWT_SECRET)).await;
    let id = format!("cond-ca-tier-{}", uuid::Uuid::new_v4().simple());
    let created = send(
        Method::POST,
        &base,
        "/admin/tls/ca-bundles",
        &admin_token(),
        None,
        Some(&json!({"id": id, "name": id, "ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.body);
    let path = format!("/admin/tls/ca-bundles/{id}");
    let operator = token_with_role(JWT_SECRET, "operator");
    let read = send(Method::GET, &base, &path, &operator, None, None).await;
    assert_eq!(read.status, 200, "{}", read.body);
    assert!(
        read.etag.is_some(),
        "a primary-key operator read carries the tag"
    );

    // An operator cannot write the record, and the role gate answers before
    // the precondition is considered.
    let forbidden = send(
        Method::PUT,
        &base,
        &path,
        &operator,
        Some("*"),
        Some(&json!({"ca_bundle_pem": tls_ca_pem()})),
    )
    .await;
    assert_eq!(forbidden.status, 403, "{}", forbidden.body);
    let cleanup = send(Method::DELETE, &base, &path, &admin_token(), None, None).await;
    assert_eq!(cleanup.status, 200, "{}", cleanup.body);
}

/// A MongoDB snapshot can hold overlapping routes and an upstream reference
/// that points nowhere. The replay after a failed restore writes both back;
/// an ordinary import of the same proxies is refused.
async fn assert_mongo_rollback_replays_the_raw_snapshot(db: &dyn DatabaseBackend) {
    use ferrum_edge::config::db_backend::{AtomicBatchGraph, BatchConfigWriteMode};
    use ferrum_edge::config::types::Proxy;

    fn graph<'a>(namespace: &'a str, proxies: &'a [Proxy]) -> AtomicBatchGraph<'a> {
        AtomicBatchGraph {
            namespace,
            consumers: &[],
            upstreams: &[],
            proxies,
            plugin_configs: &[],
            admission_lease: None,
        }
    }

    let namespace = format!("rollback-replay-{}", uuid::Uuid::new_v4().simple());
    let proxy = |id: &str, host: &str| -> Proxy {
        serde_json::from_value(json!({
            "id": id,
            "namespace": &namespace,
            "hosts": [host],
            "listen_path": "/shared",
            "backend_scheme": "http",
            "backend_host": "backend.example.com",
            "backend_port": 8080
        }))
        .unwrap()
    };
    let mut proxies = [
        proxy("exact", "api.example.com"),
        proxy("wildcard", "*.example.com"),
    ];
    let guard_owner = db
        .acquire_mtls_dns_admission_guard(&namespace)
        .await
        .unwrap();
    let guarded = BatchConfigWriteMode::GuardedAdmission {
        guard_owner: guard_owner.clone(),
    };
    let replay = BatchConfigWriteMode::RestoreRollbackReplay {
        guard_owner: guard_owner.clone(),
    };
    assert!(
        db.batch_create_config_graph_atomically(&graph(&namespace, &proxies), &guarded)
            .await
            .is_err(),
        "an ordinary import refuses the overlap"
    );

    proxies[0].upstream_id = Some("gone".to_string());
    db.batch_create_config_graph_atomically(&graph(&namespace, &proxies), &replay)
        .await
        .expect("the replay restores the snapshot as it was");
    let mut stored = db
        .load_namespace_snapshot(&namespace)
        .await
        .unwrap()
        .proxies;
    stored.sort_by(|a, b| a.id.cmp(&b.id));
    // `proxies` is in id order as well.
    let route = |proxy: &Proxy| {
        (
            proxy.id.clone(),
            proxy.hosts.clone(),
            proxy.listen_path.clone(),
            proxy.upstream_id.clone(),
        )
    };
    assert_eq!(
        stored.iter().map(route).collect::<Vec<_>>(),
        proxies.iter().map(route).collect::<Vec<_>>(),
        "the replay stores every route and reference unchanged"
    );
    db.release_mtls_dns_admission_guard(&namespace, &guard_owner)
        .await
        .unwrap();
}
