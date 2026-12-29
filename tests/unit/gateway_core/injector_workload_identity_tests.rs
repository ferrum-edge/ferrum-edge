//! Injected sidecars get an identity source and a CP/DP JWT key id (issue #7860).
//!
//! Before the fix the injector set `FERRUM_MESH_WORKLOAD_SPIFFE_ID` but nothing
//! that let the sidecar hold that identity (no CA backend, no SPIRE Agent socket,
//! no volume), so every injected sidecar exited with "mesh mode has no workload
//! identity". It also had no way to pass `FERRUM_CP_DP_GRPC_JWT_KEY_ID`, which a
//! trust-bundle (multi-namespace) control plane requires.

use base64::Engine as _;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::modes::injector::{
    InjectorConfig, JwtKeyIdSource, SPIRE_AGENT_SOCKET_VOLUME_NAME, SecretKeyRef,
    SpireAgentSocketSource, admission_response,
};
use serde_json::{Value, json};

use crate::unit::env_lock::EnvGuard;

const KEYS: &[&str] = &[
    "FERRUM_INJECTOR_ALLOW_PLAINTEXT",
    "FERRUM_INJECTOR_SIDECAR_IMAGE",
    "FERRUM_MESH_CAPTURE_MODE",
    "FERRUM_INJECTOR_JWT_SECRET_REF_NAME",
    "FERRUM_INJECTOR_JWT_SECRET_REF_KEY",
    "FERRUM_INJECTOR_JWT_KEY_ID",
    "FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY",
    "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH",
    "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER",
    "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH",
    "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME",
];

fn parse(vars: &[(&str, &str)]) -> Result<InjectorConfig, String> {
    let guard = EnvGuard::new(KEYS);
    for key in KEYS {
        guard.unset(key);
    }
    guard.set("FERRUM_INJECTOR_ALLOW_PLAINTEXT", "true");
    guard.set(
        "FERRUM_INJECTOR_SIDECAR_IMAGE",
        "ferrumedge/ferrum-edge:v9.9.9",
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

fn review(object: &Value) -> Value {
    json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "identity-1",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": object
        }
    })
}

fn admit(config: &InjectorConfig, object: &Value) -> Value {
    admission_response(review(object).to_string().as_bytes(), config).expect("admission response")
}

fn patch_ops(response: &Value) -> Vec<Value> {
    assert_eq!(
        response.pointer("/response/allowed"),
        Some(&Value::Bool(true)),
        "admission must allow: {response}"
    );
    let Some(patch) = response.pointer("/response/patch").and_then(Value::as_str) else {
        return Vec::new();
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(patch)
        .expect("base64 patch");
    serde_json::from_slice(&decoded).expect("json patch")
}

/// Minimal RFC 6902 `add` / `replace` applier, enough to replay an injector
/// patch onto the pod it was computed for.
fn apply(pod: &Value, ops: &[Value]) -> Value {
    let mut pod = pod.clone();
    for op in ops {
        let kind = op["op"].as_str().expect("op");
        let path = op["path"].as_str().expect("path");
        let value = op["value"].clone();
        let tokens: Vec<String> = path
            .split('/')
            .skip(1)
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        let (last, parents) = tokens.split_last().expect("non-root path");
        let mut target = &mut pod;
        for token in parents {
            target = match target {
                Value::Array(items) => &mut items[token.parse::<usize>().expect("index")],
                Value::Object(map) => map.get_mut(token).expect("parent exists"),
                _ => panic!("cannot descend into scalar at {path}"),
            };
        }
        match (target, kind) {
            (Value::Array(items), "add") if last == "-" => items.push(value),
            (Value::Array(items), "add") => {
                items.insert(last.parse::<usize>().expect("index"), value)
            }
            (Value::Array(items), "replace") => {
                items[last.parse::<usize>().expect("index")] = value
            }
            (Value::Object(map), "add" | "replace") => {
                map.insert(last.clone(), value);
            }
            (_, other) => panic!("unsupported op {other} at {path}"),
        }
    }
    pod
}

fn sidecar(pod: &Value) -> &Value {
    pod.pointer("/spec/initContainers")
        .and_then(Value::as_array)
        .and_then(|containers| {
            containers
                .iter()
                .find(|c| c.get("name").and_then(Value::as_str) == Some("ferrum-edge"))
        })
        .expect("injected sidecar")
}

fn env_entry<'a>(container: &'a Value, name: &str) -> Option<&'a Value> {
    container["env"]
        .as_array()
        .expect("env array")
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some(name))
}

#[test]
fn unset_options_inject_no_identity_source_and_no_key_id() {
    let config = parse(&[]).expect("config");
    assert_eq!(config.spire_agent_socket, None);
    assert_eq!(config.jwt_key_id, None);
    let injected = apply(&pod(), &patch_ops(&admit(&config, &pod())));
    let sidecar = sidecar(&injected);
    assert!(env_entry(sidecar, "FERRUM_MESH_CA_BACKEND").is_none());
    assert!(env_entry(sidecar, "FERRUM_CP_DP_GRPC_JWT_KEY_ID").is_none());
    assert!(sidecar.get("volumeMounts").is_none());
    assert!(injected.pointer("/spec/volumes").is_none());
}

#[test]
fn spire_host_path_gives_the_sidecar_a_spire_agent_identity_source() {
    let config = parse(&[(
        "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH",
        "/run/spire/agent-sockets",
    )])
    .expect("config");
    let spire = config.spire_agent_socket.clone().expect("spire config");
    assert_eq!(
        spire.source,
        SpireAgentSocketSource::HostPath("/run/spire/agent-sockets".to_string())
    );
    assert_eq!(spire.socket_path(), "/run/spire/sockets/agent.sock");

    let original = pod();
    let ops = patch_ops(&admit(&config, &original));
    let injected = apply(&original, &ops);
    let sidecar = sidecar(&injected);

    assert_eq!(
        env_entry(sidecar, "FERRUM_MESH_CA_BACKEND"),
        Some(&json!({"name": "FERRUM_MESH_CA_BACKEND", "value": "spire_agent"}))
    );
    assert_eq!(
        env_entry(sidecar, "FERRUM_MESH_SPIRE_AGENT_SOCKET"),
        Some(&json!({
            "name": "FERRUM_MESH_SPIRE_AGENT_SOCKET",
            "value": "/run/spire/sockets/agent.sock"
        }))
    );
    // The CA backend pins the fetched SVID to this identity.
    assert_eq!(
        env_entry(sidecar, "FERRUM_MESH_WORKLOAD_SPIFFE_ID").and_then(|e| e.get("value")),
        Some(&json!("spiffe://cluster.local/ns/payments/sa/api"))
    );
    assert_eq!(
        sidecar["volumeMounts"],
        json!([{
            "name": SPIRE_AGENT_SOCKET_VOLUME_NAME,
            "mountPath": "/run/spire/sockets",
            "readOnly": true
        }])
    );
    assert_eq!(
        injected["spec"]["volumes"],
        json!([{
            "name": SPIRE_AGENT_SOCKET_VOLUME_NAME,
            "hostPath": {"path": "/run/spire/agent-sockets", "type": "Directory"}
        }])
    );

    // Reinvocation of the webhook on the injected pod is a no-op, so the
    // volume is never added twice.
    assert!(
        patch_ops(&admit(&config, &injected)).is_empty(),
        "reinvocation must not patch an already injected pod"
    );
}

#[test]
fn spire_csi_driver_appends_to_existing_volumes_and_honours_mount_overrides() {
    let config = parse(&[
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER",
            "csi.spiffe.io",
        ),
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH",
            "/spiffe-workload-api/",
        ),
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME",
            "spire-agent.sock",
        ),
    ])
    .expect("config");
    let mut original = pod();
    original["spec"]["volumes"] = json!([{"name": "data", "emptyDir": {}}]);
    let injected = apply(&original, &patch_ops(&admit(&config, &original)));
    let sidecar = sidecar(&injected);

    assert_eq!(
        env_entry(sidecar, "FERRUM_MESH_SPIRE_AGENT_SOCKET").and_then(|e| e.get("value")),
        Some(&json!("/spiffe-workload-api/spire-agent.sock"))
    );
    assert_eq!(
        sidecar["volumeMounts"][0]["mountPath"],
        json!("/spiffe-workload-api/")
    );
    assert_eq!(
        injected["spec"]["volumes"],
        json!([
            {"name": "data", "emptyDir": {}},
            {
                "name": SPIRE_AGENT_SOCKET_VOLUME_NAME,
                "csi": {"driver": "csi.spiffe.io", "readOnly": true}
            }
        ])
    );
    assert!(patch_ops(&admit(&config, &injected)).is_empty());
}

#[test]
fn a_pod_already_using_the_reserved_volume_name_is_refused() {
    let config =
        parse(&[("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "/run/spire")]).expect("config");
    let mut original = pod();
    original["spec"]["volumes"] = json!([{"name": SPIRE_AGENT_SOCKET_VOLUME_NAME, "emptyDir": {}}]);
    let response = admit(&config, &original);
    assert_eq!(response.pointer("/response/allowed"), Some(&json!(false)));
    assert!(
        response["response"]["status"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("reserved volume name"),
        "{response}"
    );
}

#[test]
fn a_non_array_volumes_field_is_refused_rather_than_patched() {
    let config =
        parse(&[("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "/run/spire")]).expect("config");
    let mut original = pod();
    original["spec"]["volumes"] = json!({"name": "oops"});
    let response = admit(&config, &original);
    assert_eq!(response.pointer("/response/allowed"), Some(&json!(false)));
}

#[test]
fn static_key_id_is_injected_as_a_plain_value() {
    let config = parse(&[("FERRUM_INJECTOR_JWT_KEY_ID", " kid-payments ")]).expect("config");
    assert_eq!(
        config.jwt_key_id,
        Some(JwtKeyIdSource::Static("kid-payments".to_string()))
    );
    let injected = apply(&pod(), &patch_ops(&admit(&config, &pod())));
    assert_eq!(
        env_entry(sidecar(&injected), "FERRUM_CP_DP_GRPC_JWT_KEY_ID"),
        Some(&json!({"name": "FERRUM_CP_DP_GRPC_JWT_KEY_ID", "value": "kid-payments"}))
    );
}

/// The generated RequestAuthentication plugin has no field for the verified-token
/// cache, so the injector's own setting is the only way to turn it off in a
/// sidecar.
#[test]
fn the_verified_token_cache_limit_follows_the_injector_into_the_sidecar() {
    const LIMIT: &str = "FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES";
    let limit = |vars: &[(&str, &str)]| {
        let config = parse(vars).expect("config");
        let injected = apply(&pod(), &patch_ops(&admit(&config, &pod())));
        env_entry(sidecar(&injected), LIMIT).cloned()
    };
    assert_eq!(limit(&[]), None);
    assert_eq!(
        limit(&[(LIMIT, "0")]),
        Some(json!({"name": LIMIT, "value": "0"}))
    );
}

/// A sidecar in a cluster whose DNS domain is not `cluster.local` must read
/// Service host names with the domain the control plane uses.
#[test]
fn the_cluster_domain_follows_the_injector_into_the_sidecar() {
    const DOMAIN: &str = "FERRUM_MESH_CLUSTER_DOMAIN";
    let domain = |vars: &[(&str, &str)]| {
        let config = parse(vars).expect("config");
        let injected = apply(&pod(), &patch_ops(&admit(&config, &pod())));
        env_entry(sidecar(&injected), DOMAIN).cloned()
    };
    assert_eq!(domain(&[]), None);
    assert_eq!(
        domain(&[(DOMAIN, "corp.local")]),
        Some(json!({"name": DOMAIN, "value": "corp.local"}))
    );
}

#[test]
fn secret_key_id_is_read_from_the_signing_secret_in_the_pod_namespace() {
    let config = parse(&[
        ("FERRUM_INJECTOR_JWT_SECRET_REF_NAME", "ferrum-mesh-cp-dp"),
        ("FERRUM_INJECTOR_JWT_SECRET_REF_KEY", "jwt-secret"),
        ("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "jwt-key-id"),
    ])
    .expect("config");
    assert_eq!(
        config.jwt_key_id,
        Some(JwtKeyIdSource::SecretKey(SecretKeyRef {
            name: "ferrum-mesh-cp-dp".to_string(),
            key: "jwt-key-id".to_string(),
        }))
    );
    let injected = apply(&pod(), &patch_ops(&admit(&config, &pod())));
    let sidecar = sidecar(&injected);
    assert_eq!(
        env_entry(sidecar, "FERRUM_CP_DP_GRPC_JWT_KEY_ID"),
        Some(&json!({
            "name": "FERRUM_CP_DP_GRPC_JWT_KEY_ID",
            "valueFrom": {"secretKeyRef": {"name": "ferrum-mesh-cp-dp", "key": "jwt-key-id"}}
        }))
    );
    assert_eq!(
        env_entry(sidecar, "FERRUM_CP_DP_GRPC_JWT_SECRET"),
        Some(&json!({
            "name": "FERRUM_CP_DP_GRPC_JWT_SECRET",
            "valueFrom": {"secretKeyRef": {"name": "ferrum-mesh-cp-dp", "key": "jwt-secret"}}
        }))
    );
}

#[test]
fn invalid_identity_and_key_id_settings_fail_injector_startup() {
    let cases: &[(&[(&str, &str)], &str)] = &[
        (
            &[
                ("FERRUM_INJECTOR_JWT_KEY_ID", "kid-a"),
                ("FERRUM_INJECTOR_JWT_SECRET_REF_NAME", "s"),
                ("FERRUM_INJECTOR_JWT_SECRET_REF_KEY", "k"),
                ("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "kid"),
            ],
            "mutually exclusive",
        ),
        (
            &[("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "kid")],
            "FERRUM_INJECTOR_JWT_SECRET_REF_NAME",
        ),
        (
            &[
                ("FERRUM_INJECTOR_JWT_SECRET_REF_NAME", "s"),
                ("FERRUM_INJECTOR_JWT_SECRET_REF_KEY", "k"),
                ("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "k"),
            ],
            "must not be the signing secret",
        ),
        (
            &[("FERRUM_INJECTOR_JWT_KEY_ID", "kid\u{7}a")],
            "control characters",
        ),
        (
            &[
                ("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "/run/spire"),
                (
                    "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER",
                    "csi.spiffe.io",
                ),
            ],
            "mutually exclusive",
        ),
        (
            &[("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "run/spire")],
            "absolute path",
        ),
        (
            &[(
                "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH",
                "/run/../etc",
            )],
            "`..`",
        ),
        (
            &[
                ("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "/run/spire"),
                ("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME", "a/b.sock"),
            ],
            "single file name",
        ),
        (
            &[(
                "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER",
                "CSI.Spiffe.IO",
            )],
            "CSI driver name",
        ),
        (
            &[(
                "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH",
                "/run/spire",
            )],
            "require",
        ),
        (
            &[
                ("FERRUM_INJECTOR_JWT_SECRET_REF_NAME", "s"),
                ("FERRUM_INJECTOR_JWT_SECRET_REF_KEY", "k"),
                ("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "jwt/kid"),
            ],
            "Kubernetes Secret key",
        ),
        (
            &[
                ("FERRUM_INJECTOR_JWT_SECRET_REF_NAME", "s"),
                ("FERRUM_INJECTOR_JWT_SECRET_REF_KEY", "k"),
                ("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "."),
            ],
            "Kubernetes Secret key",
        ),
        (
            &[
                ("FERRUM_INJECTOR_JWT_SECRET_REF_NAME", "s"),
                ("FERRUM_INJECTOR_JWT_SECRET_REF_KEY", "k"),
                ("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", "..kid"),
            ],
            "Kubernetes Secret key",
        ),
    ];
    for (vars, expected) in cases {
        let err = parse(vars).expect_err(&format!("{vars:?} must be refused"));
        assert!(err.contains(expected), "{vars:?}: {err}");
    }
}

#[test]
fn reinvocation_refuses_an_injected_pod_whose_socket_volume_was_replaced() {
    let config = parse(&[(
        "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH",
        "/run/spire/sockets",
    )])
    .expect("config");
    let original = pod();
    let mut injected = apply(&original, &patch_ops(&admit(&config, &original)));
    // Another mutating webhook swaps the socket volume for an empty directory.
    injected["spec"]["volumes"] = json!([{"name": SPIRE_AGENT_SOCKET_VOLUME_NAME, "emptyDir": {}}]);
    let response = admit(&config, &injected);
    assert_eq!(
        response.pointer("/response/allowed"),
        Some(&json!(false)),
        "a socket mount with no Workload API socket must not be admitted: {response}"
    );

    // Dropping the volume entirely is refused as well (the sidecar is present).
    injected["spec"]
        .as_object_mut()
        .expect("spec")
        .remove("volumes");
    let response = admit(&config, &injected);
    assert_eq!(response.pointer("/response/allowed"), Some(&json!(false)));
}

#[test]
fn dollar_signs_reach_the_sidecar_literally() {
    // Kubernetes expands `$(VAR)` in `env[].value` and reduces `$$` to `$`.
    let config = parse(&[
        ("FERRUM_INJECTOR_JWT_KEY_ID", "tenant$$key$(HOME)"),
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH",
            "/run/spire/sockets",
        ),
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH",
            "/run/$spire",
        ),
    ])
    .expect("config");
    let injected = apply(&pod(), &patch_ops(&admit(&config, &pod())));
    let sidecar = sidecar(&injected);
    assert_eq!(
        env_entry(sidecar, "FERRUM_CP_DP_GRPC_JWT_KEY_ID").and_then(|e| e.get("value")),
        Some(&json!("tenant$$$$key$$(HOME)"))
    );
    assert_eq!(
        env_entry(sidecar, "FERRUM_MESH_SPIRE_AGENT_SOCKET").and_then(|e| e.get("value")),
        Some(&json!("/run/$$spire/agent.sock"))
    );
    // `mountPath` is not subject to expansion and stays literal.
    assert_eq!(
        sidecar["volumeMounts"][0]["mountPath"],
        json!("/run/$spire")
    );
}

#[test]
fn a_socket_path_beyond_the_unix_limit_fails_startup() {
    // 100-byte directory + "/agent.sock" = 111 bytes > 107.
    let long_dir = format!("/{}", "s".repeat(99));
    let err = parse(&[
        ("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "/run/spire"),
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH",
            long_dir.as_str(),
        ),
    ])
    .expect_err("an over-long socket path must be refused");
    assert!(err.contains("Unix socket path limit"), "{err}");

    // Exactly at the limit is accepted.
    let dir = format!("/{}", "s".repeat(95));
    let config = parse(&[
        ("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", "/run/spire"),
        (
            "FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH",
            dir.as_str(),
        ),
    ])
    .expect("a 107-byte socket path fits");
    assert_eq!(
        config
            .spire_agent_socket
            .expect("spire")
            .socket_path()
            .len(),
        107
    );
}

fn stated_workload_ports(pod: &Value) -> &str {
    env_entry(sidecar(pod), "FERRUM_MESH_WORKLOAD_PORTS")
        .and_then(|entry| entry.get("value"))
        .and_then(Value::as_str)
        .expect("the sidecar is told the workload's ports")
}

/// The control plane publishes a pod once it is Ready, so a starting sidecar
/// learns its own workload's ports from the injector.
#[test]
fn the_sidecar_is_told_which_ports_its_workload_serves() {
    let config = parse(&[]).expect("config");

    let undeclared = pod();
    let injected = apply(&undeclared, &patch_ops(&admit(&config, &undeclared)));
    assert_eq!(stated_workload_ports(&injected), "none");

    let mut declared = pod();
    declared["spec"]["containers"] = json!([
        {
            "name": "app",
            "image": "app:test",
            "ports": [{"containerPort": 8080, "name": "http"}],
            // Probed but not declared: the application serves it all the same.
            "readinessProbe": {"tcpSocket": {"port": 9090}}
        },
        {"name": "admin", "image": "admin:test", "ports": [{"containerPort": 7000}]}
    ]);
    declared["spec"]["initContainers"] = json!([
        {
            "name": "log-shipper",
            "image": "log:test",
            "restartPolicy": "Always",
            "ports": [{"containerPort": 2020}]
        },
        // An ordinary init container has exited before the application starts.
        {"name": "migrate", "image": "migrate:test", "ports": [{"containerPort": 6000}]}
    ]);
    let injected = apply(&declared, &patch_ops(&admit(&config, &declared)));
    assert_eq!(stated_workload_ports(&injected), "2020,7000,8080,9090");

    // A webhook reinvocation computes the same sidecar, even when another
    // webhook added a container in between.
    let mut changed = injected.clone();
    changed["spec"]["containers"]
        .as_array_mut()
        .expect("containers")
        .push(json!({"name": "late", "image": "late:test", "ports": [{"containerPort": 5000}]}));
    let reinvoked = apply(&changed, &patch_ops(&admit(&config, &changed)));
    assert_eq!(stated_workload_ports(&reinvoked), "2020,7000,8080,9090");
}
