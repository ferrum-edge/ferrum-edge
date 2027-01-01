//! The Admin API repairs a stored resource that the store cannot decode, shared
//! by the SQLite, PostgreSQL, MySQL, and MongoDB suites (issues #2997, #8520).
//!
//! A `PUT` or a `DELETE` of the damaged resource is the only repair that needs
//! no direct database access, so it must not depend on the damaged content, and
//! it must not look like a database outage.

use reqwest::Method;
use serde_json::{Value, json};
use std::future::Future;

/// The Admin API of a gateway, as an administrator of one namespace sees it.
pub struct RepairApi {
    pub base_url: String,
    pub token: String,
    pub namespace: String,
}

impl RepairApi {
    pub async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> (u16, Value) {
        let mut request = reqwest::Client::new()
            .request(method.clone(), format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .header("X-Ferrum-Namespace", &self.namespace);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .unwrap_or_else(|error| panic!("{method} {path}: {error}"));
        let status = response.status().as_u16();
        let text = response.text().await.expect("read the response");
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn create(&self, path: &str, body: &Value) {
        let (status, reply) = self.call(Method::POST, path, Some(body)).await;
        assert_eq!(status, 201, "create {path} {}: {reply}", body["id"]);
    }
}

/// One resource type: its table or collection, its Admin API path, and bodies
/// for the resource before the damage and for the `PUT` that repairs it.
struct Kind {
    table: &'static str,
    path: &'static str,
    stored: fn(&str) -> Value,
    repaired: fn(&str) -> Value,
}

fn consumer(id: &str, username: String) -> Value {
    json!({
        "id": id,
        "username": username,
        "custom_id": format!("custom-{id}"),
        "credentials": {
            "mtls_auth": [{"identity": format!("{id}.example.com")}],
            "keyauth": [{"key": format!("key-of-{id}-with-enough-length")}],
        },
    })
}

/// What a write of a plugin config that no proxy references has to state.
const NO_PROXIES: &str = "?expected_proxy_ids=";

const KINDS: [Kind; 4] = [
    Kind {
        table: "proxies",
        path: "/proxies",
        stored: |id| {
            json!({"id": id, "listen_path": format!("/{id}"),
                "backend_host": "backend.example.com", "backend_port": 8080})
        },
        repaired: |id| {
            json!({"id": id, "listen_path": format!("/{id}"),
                "backend_host": "repaired.example.com", "backend_port": 8081})
        },
    },
    Kind {
        table: "consumers",
        path: "/consumers",
        stored: |id| consumer(id, format!("user-{id}")),
        repaired: |id| consumer(id, format!("repaired-{id}")),
    },
    Kind {
        table: "upstreams",
        path: "/upstreams",
        stored: |id| json!({"id": id, "targets": [{"host": "a.example.com", "port": 8080}]}),
        repaired: |id| json!({"id": id, "targets": [{"host": "b.example.com", "port": 8081}]}),
    },
    Kind {
        table: "plugin_configs",
        path: "/plugins/config",
        stored: |id| {
            json!({"id": id, "plugin_name": "cors", "scope": "global", "enabled": true,
                "config": {"allowed_origins": ["https://a.example.com"]}})
        },
        repaired: |id| {
            json!({"id": id, "plugin_name": "cors", "scope": "global", "enabled": true,
                "config": {"allowed_origins": ["https://b.example.com"]}})
        },
    },
];

/// Damage one resource of each type and repair it, by `PUT` and by `DELETE`.
///
/// `damage(table, id)` makes the stored resource undecodable. The round runs
/// twice. The second one has a `san_dns` policy, so every guarded write reads
/// the whole namespace for its admission check. It leaves two damaged consumers
/// in the namespace.
pub async fn assert_undecodable_resources_are_repaired<D, F>(
    api: &RepairApi,
    label: &str,
    damage: D,
) where
    D: Fn(&'static str, String) -> F,
    F: Future<Output = ()>,
{
    assert_repairs_keep_references(api, label, &damage).await;
    assert_spec_owned_proxy_is_repaired(api, label, &damage).await;
    assert_damaged_plugin_configs_are_repaired_in_turn(api, label, &damage).await;

    let policy = format!("{label}-san-dns");
    for guarded in [false, true] {
        if guarded {
            let body = json!({"id": policy, "plugin_name": "mtls_auth", "scope": "global",
                "config": {"cert_field": "san_dns"}});
            api.create("/plugins/config", &body).await;
        }
        for kind in &KINDS {
            for method in [Method::PUT, Method::DELETE] {
                let id = format!("{label}-{guarded}-{method}-{}", kind.table).to_lowercase();
                assert_repaired(api, kind, &method, &id, &damage).await;
            }
        }
    }

    // The repair leaves out only its own resource. With the policy in place,
    // another damaged one still stops it, and the policy cannot be removed
    // either, because that compares the identities of all consumers. Only the
    // database can repair these two, so they stay damaged.
    let kind = &KINDS[1];
    let [first, second] = ["first", "second"].map(|name| format!("{label}-{name}"));
    for id in [&first, &second] {
        api.create(kind.path, &(kind.stored)(id)).await;
    }
    for id in [&first, &second] {
        damage(kind.table, id.clone()).await;
    }
    let consumer = format!("{}/{first}", kind.path);
    for (method, path, body) in [
        (Method::PUT, consumer.clone(), Some((kind.repaired)(&first))),
        (Method::DELETE, consumer, None),
        (
            Method::DELETE,
            format!("/plugins/config/{policy}{NO_PROXIES}"),
            None,
        ),
    ] {
        let (status, reply) = api.call(method.clone(), &path, body.as_ref()).await;
        assert!(status >= 500, "{method} {path}: {status} {reply}");
    }
}

/// A repair is refused, as for an intact resource, if it would leave something
/// that refers to what was there: a consumer that an `access_control` names, or
/// a log schema that a logging plugin uses.
async fn assert_repairs_keep_references<D, F>(api: &RepairApi, label: &str, damage: &D)
where
    D: Fn(&'static str, String) -> F,
    F: Future<Output = ()>,
{
    // The id is also the username, so the reserved identity values show one value.
    let named = format!("{label}-named");
    let member = json!({"id": named, "username": named});
    let list = json!({"id": format!("{label}-acl"), "plugin_name": "access_control",
        "scope": "proxy_group", "config": {"allowed_consumers": [named]}});
    let schema = json!({"id": format!("{label}-schema"), "plugin_name": "transaction_log_schema",
        "scope": "global", "config": {"schemas": {"audit": {"summary_type": "both"}}}});
    let logger = json!({"id": format!("{label}-logger"), "plugin_name": "stdout_logging",
        "scope": "global", "config": {"schema_ref": "audit"}});
    let unrelated = json!({"id": schema["id"], "plugin_name": "cors", "scope": "global",
        "enabled": true, "config": {}});
    let mut kept_schema = schema.clone();
    kept_schema["enabled"] = json!(true);

    for (table, path, query, stored, referrer, replaced, kept, refusal) in [
        (
            "consumers",
            "/consumers",
            "",
            &member,
            &list,
            json!({"id": named, "username": format!("{named}-new")}),
            &member,
            409,
        ),
        (
            "plugin_configs",
            "/plugins/config",
            NO_PROXIES,
            &schema,
            &logger,
            unrelated,
            &kept_schema,
            400,
        ),
    ] {
        api.create(path, stored).await;
        api.create("/plugins/config", referrer).await;
        let id = stored["id"].as_str().expect("id");
        damage(table, id.to_string()).await;

        let target = format!("{path}/{id}{query}");
        for (method, body, expected) in [
            (Method::PUT, Some(&replaced), refusal),
            (Method::DELETE, None, refusal),
            (Method::PUT, Some(kept), 200),
        ] {
            let (status, reply) = api.call(method.clone(), &target, body).await;
            assert_eq!(status, expected, "{method} {target} {body:?}: {reply}");
        }

        let referrer = referrer["id"].as_str().expect("id");
        for target in [
            format!("/plugins/config/{referrer}{NO_PROXIES}"),
            target.clone(),
        ] {
            let (status, reply) = api.call(Method::DELETE, &target, None).await;
            assert_eq!(status, 204, "DELETE {target}: {reply}");
        }
    }
}

/// Another damaged plugin config does not stop the repair of the first one.
async fn assert_damaged_plugin_configs_are_repaired_in_turn<D, F>(
    api: &RepairApi,
    label: &str,
    damage: &D,
) where
    D: Fn(&'static str, String) -> F,
    F: Future<Output = ()>,
{
    let stored = [
        (
            "cors",
            json!({"allowed_origins": ["https://a.example.com"]}),
        ),
        ("correlation_id", json!({})),
        ("stdout_logging", json!({})),
    ]
    .map(|(name, config)| {
        json!({"id": format!("{label}-{name}"), "plugin_name": name, "scope": "global",
            "enabled": true, "config": config})
    });
    for plugin in &stored {
        api.create("/plugins/config", plugin).await;
    }
    for plugin in &stored {
        damage("plugin_configs", plugin["id"].as_str().expect("id").into()).await;
    }
    // A gateway that meets the other damaged ones cannot apply the write yet.
    for (plugin, method) in stored
        .iter()
        .zip([Method::PUT, Method::DELETE, Method::PUT])
    {
        let path = format!(
            "/plugins/config/{}{NO_PROXIES}",
            plugin["id"].as_str().expect("id")
        );
        let path = format!("{path}&apply=async");
        let body = (method == Method::PUT).then_some(plugin);
        let (status, reply) = api.call(method.clone(), &path, body).await;
        assert!(
            (200..300).contains(&status),
            "{method} {path}: {status} {reply}"
        );
    }
    for plugin in [&stored[0], &stored[2]] {
        let path = format!(
            "/plugins/config/{}{NO_PROXIES}",
            plugin["id"].as_str().expect("id")
        );
        let (status, reply) = api.call(Method::DELETE, &path, None).await;
        assert_eq!(status, 204, "DELETE {path}: {reply}");
    }
}

/// A proxy that an API spec owns keeps its owner, and with it the right to use
/// the upstream of that spec.
async fn assert_spec_owned_proxy_is_repaired<D, F>(api: &RepairApi, label: &str, damage: &D)
where
    D: Fn(&'static str, String) -> F,
    F: Future<Output = ()>,
{
    let (proxy, upstream) = (format!("{label}-owned"), format!("{label}-owned-upstream"));
    let document = json!({
        "openapi": "3.0.3", "info": {"title": "Owned", "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": proxy, "listen_path": format!("/{proxy}"),
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-upstream": {"id": upstream, "targets": [
            {"host": "backend.example.com", "port": 8080}
        ]},
    });
    let (status, spec) = api.call(Method::POST, "/api-specs", Some(&document)).await;
    assert_eq!(status, 201, "{spec}");
    damage("proxies", proxy.clone()).await;

    let path = format!("/proxies/{proxy}");
    let mut body = document["x-ferrum-proxy"].clone();
    body["upstream_id"] = json!(upstream);
    let (status, reply) = api.call(Method::PUT, &path, Some(&body)).await;
    assert_eq!(status, 200, "PUT {path}: {reply}");
    let (status, reply) = api.call(Method::GET, &path, None).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["upstream_id"], upstream.as_str(), "{reply}");
    assert_eq!(reply["api_spec_id"], spec["id"], "{reply}");

    let target = format!("/api-specs/{}", spec["id"].as_str().expect("spec id"));
    let (status, reply) = api.call(Method::DELETE, &target, None).await;
    assert_eq!(status, 204, "{reply}");
    let (status, _) = api.call(Method::GET, &path, None).await;
    assert_eq!(status, 404, "the spec still owns the repaired proxy");
}

async fn assert_repaired<D, F>(api: &RepairApi, kind: &Kind, method: &Method, id: &str, damage: &D)
where
    D: Fn(&'static str, String) -> F,
    F: Future<Output = ()>,
{
    let stored = (kind.stored)(id);
    api.create(kind.path, &stored).await;
    damage(kind.table, id.to_string()).await;

    let path = format!("{}/{id}", kind.path);
    let repaired = (kind.repaired)(id);
    let body = (*method == Method::PUT).then_some(&repaired);
    let query = match kind.table {
        "plugin_configs" => NO_PROXIES,
        _ => "",
    };
    let target = format!("{path}{query}");
    let (status, reply) = api.call(method.clone(), &target, body).await;
    assert!(
        (200..300).contains(&status),
        "{method} {path} must repair it: {status} {reply}"
    );

    let (status, reply) = api.call(Method::GET, &path, None).await;
    if *method == Method::DELETE {
        assert_eq!(status, 404, "{path}: {reply}");
    } else {
        assert_eq!(status, 200, "{path}: {reply}");
        for field in [
            "/backend_host",
            "/username",
            "/targets/0/host",
            "/config/allowed_origins",
        ] {
            if let Some(expected) = repaired.pointer(field) {
                assert_eq!(reply.pointer(field), Some(expected), "{path}{field}");
            }
        }
    }

    // The repaired consumer gave up its old username, so another can have it.
    if kind.table == "consumers" {
        let heir = json!({"id": format!("{id}-heir"), "username": stored["username"]});
        api.create(kind.path, &heir).await;
    }
    let (status, reply) = api.call(Method::GET, "/backup", None).await;
    assert_eq!(status, 200, "{method} {path} left damage behind: {reply}");
}
