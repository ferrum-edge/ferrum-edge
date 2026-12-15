//! Opt-in Prometheus scrape of injected sidecars (issue #8057).
//!
//! The sidecar admin listener stays on loopback by default, so no scrape can
//! reach a sidecar's `/metrics`. `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS`
//! opens it to the listed sources only: the listener binds the pod address,
//! admits those sources plus loopback (the exec health probe), grants them the
//! metrics tier, declares a named port for a PodMonitor, and is left out of
//! iptables inbound capture so the scrape is not redirected into mesh mTLS.

use base64::Engine as _;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::modes::injector::{
    InjectorConfig, SIDECAR_METRICS_PORT_NAME, admission_response,
    parse_sidecar_metrics_allowed_cidrs,
};
use serde_json::{Value, json};

use crate::unit::env_lock::EnvGuard;

const KEYS: &[&str] = &[
    "FERRUM_INJECTOR_ALLOW_PLAINTEXT",
    "FERRUM_INJECTOR_SIDECAR_IMAGE",
    "FERRUM_MESH_CAPTURE_MODE",
    "FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS",
];

const SCRAPE_ENV: [&str; 3] = [
    "FERRUM_ADMIN_BIND_ADDRESS",
    "FERRUM_ADMIN_ALLOWED_CIDRS",
    "FERRUM_METRICS_ALLOWED_CIDRS",
];

fn parse(vars: &[(&str, &str)]) -> Result<InjectorConfig, String> {
    let guard = EnvGuard::new(KEYS);
    for key in KEYS {
        guard.unset(key);
    }
    guard.set("FERRUM_INJECTOR_ALLOW_PLAINTEXT", "true");
    guard.set(
        "FERRUM_INJECTOR_SIDECAR_IMAGE",
        "ferrumedge/ferrum-edge:v9.9.9-ebpf-tools",
    );
    for (key, value) in vars {
        guard.set(key, value);
    }
    InjectorConfig::from_env_config(&EnvConfig::default())
}

fn pod() -> Value {
    json!({
        "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
        "spec": {
            "serviceAccountName": "api",
            "containers": [{"name": "app", "image": "app:test"}]
        }
    })
}

fn admit(config: &InjectorConfig) -> Vec<Value> {
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "metrics-1",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": pod()
        }
    });
    let response =
        admission_response(review.to_string().as_bytes(), config).expect("admission response");
    assert_eq!(
        response.pointer("/response/allowed"),
        Some(&Value::Bool(true)),
        "admission must allow: {response}"
    );
    let patch = response
        .pointer("/response/patch")
        .and_then(Value::as_str)
        .expect("pod is injected");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(patch)
        .expect("base64 patch");
    serde_json::from_slice(&decoded).expect("json patch")
}

fn added_container<'a>(ops: &'a [Value], name: &str) -> Option<&'a Value> {
    ops.iter()
        .filter(|op| op["op"] == "add")
        .map(|op| &op["value"])
        .find(|value| value.get("name").and_then(Value::as_str) == Some(name))
}

fn sidecar(ops: &[Value]) -> &Value {
    added_container(ops, "ferrum-edge").expect("injected sidecar")
}

fn env_value<'a>(container: &'a Value, name: &str) -> Option<&'a str> {
    container["env"]
        .as_array()
        .expect("env array")
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|e| e.get("value"))
        .and_then(Value::as_str)
}

fn init_script(ops: &[Value]) -> &str {
    added_container(ops, "ferrum-edge-init").expect("iptables init container")["args"][0]
        .as_str()
        .expect("init script")
}

const ADMIN_INBOUND_RETURN: &str = "FERRUM_MESH_INBOUND -p tcp --dport 9000 -j RETURN";

#[test]
fn unset_keeps_the_sidecar_admin_listener_on_loopback() {
    let config = parse(&[("FERRUM_MESH_CAPTURE_MODE", "iptables")]).expect("config");
    assert!(config.sidecar_metrics_allowed_cidrs.is_empty());
    let ops = admit(&config);
    let sidecar = sidecar(&ops);
    for name in SCRAPE_ENV {
        assert_eq!(env_value(sidecar, name), None, "{name} must stay unset");
    }
    assert_eq!(
        sidecar["ports"],
        json!([
            {"containerPort": 15001, "name": "outbound"},
            {"containerPort": 15006, "name": "inbound"}
        ])
    );
    assert!(
        !init_script(&ops).contains(ADMIN_INBOUND_RETURN),
        "the admin port must stay captured while nothing may scrape it"
    );
}

#[test]
fn allowed_cidrs_open_the_admin_listener_to_those_sources_only() {
    let config = parse(&[
        ("FERRUM_MESH_CAPTURE_MODE", "iptables"),
        (
            "FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS",
            " 10.42.0.0/16 , 10.43.7.0/24 ",
        ),
    ])
    .expect("config");
    let ops = admit(&config);
    let sidecar = sidecar(&ops);

    assert_eq!(
        env_value(sidecar, "FERRUM_ADMIN_BIND_ADDRESS"),
        Some("0.0.0.0")
    );
    // Loopback stays admitted: the exec health probe connects to 127.0.0.1.
    assert_eq!(
        env_value(sidecar, "FERRUM_ADMIN_ALLOWED_CIDRS"),
        Some("127.0.0.1/32,10.42.0.0/16,10.43.7.0/24")
    );
    assert_eq!(
        env_value(sidecar, "FERRUM_METRICS_ALLOWED_CIDRS"),
        Some("10.42.0.0/16,10.43.7.0/24")
    );
    let ports = sidecar["ports"].as_array().expect("ports");
    assert!(
        ports.contains(&json!({"containerPort": 9000, "name": SIDECAR_METRICS_PORT_NAME})),
        "the PodMonitor scrapes a named admin port: {ports:?}"
    );
    assert!(
        init_script(&ops).contains(ADMIN_INBOUND_RETURN),
        "inbound capture would redirect the scrape into the mesh mTLS listener"
    );
}

#[test]
fn an_ipv6_source_binds_the_ipv6_wildcard_and_admits_both_loopbacks() {
    let config = parse(&[(
        "FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS",
        "10.42.0.0/16,fd00:42::/64",
    )])
    .expect("config");
    let ops = admit(&config);
    let sidecar = sidecar(&ops);
    assert_eq!(env_value(sidecar, "FERRUM_ADMIN_BIND_ADDRESS"), Some("::"));
    assert_eq!(
        env_value(sidecar, "FERRUM_ADMIN_ALLOWED_CIDRS"),
        Some("127.0.0.1/32,::1/128,10.42.0.0/16,fd00:42::/64")
    );
    // Explicit capture mode has no init container; the port is still declared.
    assert!(added_container(&ops, "ferrum-edge-init").is_none());
    assert!(
        sidecar["ports"]
            .as_array()
            .expect("ports")
            .contains(&json!({"containerPort": 9000, "name": SIDECAR_METRICS_PORT_NAME}))
    );
}

#[test]
fn a_list_that_admits_a_whole_family_or_is_malformed_is_refused() {
    for raw in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0/1,128.0.0.0/1",
        "10.42.0.0",
        "10.42.0.0/33",
        "not-a-cidr/8",
    ] {
        let err = parse_sidecar_metrics_allowed_cidrs(Some(raw))
            .expect_err("an unrestricted or malformed list must be refused");
        assert!(
            err.contains("FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS"),
            "the error names the setting: {err}"
        );
    }
    assert!(
        parse(&[("FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS", "0.0.0.0/0")]).is_err(),
        "the injector refuses to start with an unrestricted list"
    );
    for raw in [None, Some(""), Some(" , ")] {
        assert_eq!(
            parse_sidecar_metrics_allowed_cidrs(raw).expect("empty is off"),
            Vec::<String>::new()
        );
    }
}
