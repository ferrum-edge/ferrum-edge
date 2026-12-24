//! Opt-in Prometheus scrape of injected sidecars (issue #8057).
//!
//! The sidecar admin listener stays on loopback by default, so no scrape can
//! reach a sidecar's `/metrics`. `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS`
//! opens it to the listed sources only: the listener binds the pod address,
//! admits those sources plus loopback (the exec health probe), grants them the
//! metrics tier, declares a named port for a PodMonitor, and is left out of
//! iptables inbound capture so the scrape is not redirected into mesh mTLS,
//! only in the address families the listed sources use.
//! The pod is labeled with the injector's owner so a PodMonitor selects only
//! the pods its own release opened.

use base64::Engine as _;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::modes::injector::{
    DEFAULT_SIDECAR_METRICS_OWNER, InjectorConfig, SIDECAR_METRICS_LABEL,
    SIDECAR_METRICS_PORT_NAME, SidecarMetricsConfig, admission_response,
    parse_sidecar_metrics_allowed_cidrs, parse_sidecar_metrics_config,
};
use serde_json::{Value, json};

use crate::unit::env_lock::EnvGuard;

const KEYS: &[&str] = &[
    "FERRUM_INJECTOR_ALLOW_PLAINTEXT",
    "FERRUM_INJECTOR_SIDECAR_IMAGE",
    "FERRUM_MESH_CAPTURE_MODE",
    "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS",
    "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS",
    "FERRUM_MESH_IP6TABLES_ENABLED",
    "FERRUM_MESH_CAPTURE_UDP_ENABLED",
    "FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS",
    "FERRUM_INJECTOR_SIDECAR_METRICS_OWNER",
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
    admit_pod(config, &pod())
}

fn admit_pod(config: &InjectorConfig, object: &Value) -> Vec<Value> {
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "metrics-1",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": object
        }
    });
    let response =
        admission_response(review.to_string().as_bytes(), config).expect("admission response");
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

/// Minimal RFC 6902 `add` applier, enough to replay an injector patch onto the
/// pod it was computed for.
fn apply(pod: &Value, ops: &[Value]) -> Value {
    let mut pod = pod.clone();
    for op in ops {
        assert_eq!(op["op"], "add", "only add ops are replayed: {op}");
        let path = op["path"].as_str().expect("path");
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
        let value = op["value"].clone();
        match target {
            Value::Array(items) if last == "-" => items.push(value),
            Value::Array(items) => items.insert(last.parse::<usize>().expect("index"), value),
            Value::Object(map) => {
                map.insert(last.clone(), value);
            }
            _ => panic!("cannot add into scalar at {path}"),
        }
    }
    pod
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

/// Linux starts no program with an argument of 128 KiB. A pod that lists many
/// ports has a longer setup script, which is passed in pieces.
#[test]
fn a_long_init_script_is_split_into_arguments_that_linux_accepts() {
    let config = parse(&[("FERRUM_MESH_CAPTURE_MODE", "iptables")]).expect("config");
    let init_args = |ports: std::ops::Range<u16>| -> Vec<String> {
        let ports: Vec<String> = ports.map(|port| port.to_string()).collect();
        let mut object = pod();
        object["metadata"]["annotations"] =
            json!({"ferrum.io/includeOutboundPorts": ports.join(",")});
        let ops = admit_pod(&config, &object);
        let container = added_container(&ops, "ferrum-edge-init").expect("init container");
        assert_eq!(container["command"], json!(["/bin/sh", "-c"]));
        serde_json::from_value(container["args"].clone()).expect("string arguments")
    };

    let [short]: [String; 1] = init_args(20000..20002).try_into().expect("one argument");
    let long = init_args(20000..21000);
    let [_, _, pieces @ ..] = long.as_slice() else {
        panic!("a launcher, its name, and the pieces: {long:?}");
    };
    assert!(pieces.len() > 1);
    for argument in &long {
        assert!(argument.len() < 128 * 1024, "{}", argument.len());
    }
    // The pieces are the whole script, in order.
    let script = pieces.join("\n");
    assert_eq!(script.lines().next(), short.lines().next());
    assert_eq!(script.lines().last(), short.lines().last());
    for port in 20000..21000 {
        assert!(script.contains(&format!("--dport {port} ")), "{port}");
    }

    // The launcher runs them as one script that stops at the first failure.
    #[cfg(unix)]
    for (last_piece, expected) in [("echo \"$step  end\"", "a  end\n"), ("false", "")] {
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .args(&long[..2])
            .args(["set -e\nstep=a", last_piece, "ls /nonexistent || true"])
            .output()
            .expect("run the launcher");
        assert_eq!(output.status.success(), !expected.is_empty());
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    }
}

/// The `--host` each exec health probe dials.
fn probe_hosts(sidecar: &Value) -> [&str; 2] {
    ["startupProbe", "readinessProbe"].map(|probe| {
        let command = sidecar[probe]["exec"]["command"]
            .as_array()
            .expect("exec probe command");
        let host = command
            .iter()
            .position(|arg| arg == "--host")
            .expect("--host flag");
        command[host + 1].as_str().expect("host")
    })
}

const ADMIN_INBOUND_RETURN: &str = "FERRUM_MESH_INBOUND -p tcp --dport 9000 -j RETURN";

#[test]
fn unset_keeps_the_sidecar_admin_listener_on_loopback() {
    let config = parse(&[("FERRUM_MESH_CAPTURE_MODE", "iptables")]).expect("config");
    assert_eq!(config.sidecar_metrics, None);
    let ops = admit(&config);
    assert_eq!(
        apply(&pod(), &ops)["metadata"]["labels"],
        pod()["metadata"]["labels"]
    );
    let sidecar = sidecar(&ops);
    for name in SCRAPE_ENV {
        assert_eq!(env_value(sidecar, name), None, "{name} must stay unset");
    }
    assert_eq!(probe_hosts(sidecar), ["127.0.0.1", "127.0.0.1"]);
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
    assert_eq!(probe_hosts(sidecar), ["127.0.0.1", "127.0.0.1"]);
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
    // The pod keeps its own labels and gains the default owner label.
    let injected = apply(&pod(), &ops);
    assert_eq!(
        injected["metadata"]["labels"],
        json!({"ferrum.io/mesh": "enabled", SIDECAR_METRICS_LABEL: DEFAULT_SIDECAR_METRICS_OWNER})
    );
}

#[test]
fn the_owner_label_names_the_release_and_survives_reinvocation() {
    let config = parse(&[
        ("FERRUM_MESH_CAPTURE_MODE", "iptables"),
        (
            "FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS",
            "10.42.0.0/16",
        ),
        ("FERRUM_INJECTOR_SIDECAR_METRICS_OWNER", "mesh-a"),
    ])
    .expect("config");
    assert_eq!(
        config.sidecar_metrics,
        Some(SidecarMetricsConfig {
            allowed_cidrs: vec!["10.42.0.0/16".to_string()],
            owner: "mesh-a".to_string(),
        })
    );

    // A pod without any labels gets a labels object carrying only the owner.
    let mut bare = pod();
    bare["metadata"] = json!({"annotations": {"ferrum.io/inject": "true"}});
    let bare_injected = apply(&bare, &admit_pod(&config, &bare));
    assert_eq!(
        bare_injected["metadata"]["labels"],
        json!({SIDECAR_METRICS_LABEL: "mesh-a"})
    );

    let injected = apply(&pod(), &admit(&config));
    assert_eq!(
        injected["metadata"]["labels"][SIDECAR_METRICS_LABEL],
        "mesh-a"
    );
    // Reinvocation of the webhook on the injected pod is a no-op.
    assert!(admit_pod(&config, &injected).is_empty());

    // A later mutation that drops or rewrites the label gets only the label back.
    for label in [None, Some("mesh-b")] {
        let mut mutated = injected.clone();
        let labels = mutated["metadata"]["labels"]
            .as_object_mut()
            .expect("labels");
        match label {
            None => {
                labels.remove(SIDECAR_METRICS_LABEL);
            }
            Some(other) => {
                labels.insert(SIDECAR_METRICS_LABEL.to_string(), json!(other));
            }
        }
        let ops = admit_pod(&config, &mutated);
        assert_eq!(
            ops,
            vec![json!({
                "op": "add",
                "path": "/metadata/labels/ferrum.io~1sidecar-metrics",
                "value": "mesh-a"
            })]
        );
        assert_eq!(apply(&mutated, &ops), injected);
    }
}

#[test]
fn an_owner_must_be_a_label_value_and_needs_a_cidr_list() {
    for owner in ["", "  "] {
        assert_eq!(
            parse_sidecar_metrics_config(Some("10.42.0.0/16"), Some(owner))
                .expect("blank owner takes the default")
                .map(|metrics| metrics.owner),
            Some(DEFAULT_SIDECAR_METRICS_OWNER.to_string())
        );
    }
    let too_long = "a".repeat(64);
    for owner in ["-mesh", "mesh-", "mesh/a", "mesh a", too_long.as_str()] {
        let err = parse_sidecar_metrics_config(Some("10.42.0.0/16"), Some(owner))
            .expect_err("an owner that is not a label value is refused");
        assert!(
            err.contains("FERRUM_INJECTOR_SIDECAR_METRICS_OWNER"),
            "{err}"
        );
        assert!(
            !err.contains(owner.trim()) || owner.trim().is_empty(),
            "{err}"
        );
    }
    let err = parse_sidecar_metrics_config(None, Some("mesh-a"))
        .expect_err("an owner without a scrape list is refused");
    assert!(
        err.contains("FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS"),
        "{err}"
    );
    assert_eq!(parse_sidecar_metrics_config(Some(" "), None), Ok(None));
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
    // The probes dial the IPv6 loopback, which the `::` wildcard always serves.
    assert_eq!(probe_hosts(sidecar), ["::1", "::1"]);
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
fn an_ipv4_mapped_range_keeps_the_ipv4_listener() {
    // The sidecar's allowlist parser reads `::ffff:10.42.0.0/112` as
    // `10.42.0.0/16`, so it must not move the listener to the IPv6 wildcard.
    let config = parse(&[(
        "FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS",
        "::ffff:10.42.0.0/112",
    )])
    .expect("config");
    let ops = admit(&config);
    let sidecar = sidecar(&ops);
    assert_eq!(
        env_value(sidecar, "FERRUM_ADMIN_BIND_ADDRESS"),
        Some("0.0.0.0")
    );
    assert_eq!(
        env_value(sidecar, "FERRUM_ADMIN_ALLOWED_CIDRS"),
        Some("127.0.0.1/32,::ffff:10.42.0.0/112")
    );
    assert_eq!(probe_hosts(sidecar), ["127.0.0.1", "127.0.0.1"]);
}

/// Whether `binary` leaves TCP 9000 out of inbound capture. The family's
/// catch-all redirect must be present, so `false` means "still captured". An
/// uncaptured port is reserved for the proxy UID, and only then.
fn admin_port_excluded(script: &str, binary: &str) -> bool {
    let rule = |rule: &str| {
        script.find(&format!(
            "{binary} -t nat -w 5 -A FERRUM_MESH_INBOUND -p tcp {rule}"
        ))
    };
    let redirect = rule("-j REDIRECT --to-ports 15006")
        .unwrap_or_else(|| panic!("{binary} must capture inbound TCP:\n{script}"));
    let exclusion = rule("--dport 9000 -j RETURN");
    assert_eq!(
        script.contains(&format!(
            "{binary} -t filter -w 5 -A FERRUM_MESH_PORT_OWNER -p tcp --sport 9000 \
             -m owner --socket-exists ! --uid-owner 1337 -j DROP"
        )),
        exclusion.is_some(),
        "{binary}: the owner rule must follow the exclusion:\n{script}"
    );
    match exclusion {
        Some(exclusion) => {
            assert!(
                exclusion < redirect,
                "{binary}: a RETURN after the redirect never matches:\n{script}"
            );
            true
        }
        None => false,
    }
}

#[test]
fn the_admin_port_leaves_inbound_capture_only_in_the_families_the_scrape_uses() {
    // (allowed CIDRs, admin bind, excluded from iptables, from ip6tables)
    for (cidrs, bind, ipv4, ipv6) in [
        (None, None, false, false),
        // The listener binds `0.0.0.0` and owns no IPv6 socket on the port.
        (Some("10.42.0.0/16"), Some("0.0.0.0"), true, false),
        (Some("::ffff:10.42.0.0/112"), Some("0.0.0.0"), true, false),
        (Some("fd00:42::/64"), Some("::"), false, true),
        (Some("10.42.0.0/16,fd00:42::/64"), Some("::"), true, true),
        (Some("fd00:42::/64,10.42.0.0/16"), Some("::"), true, true),
    ] {
        let mut vars = vec![
            ("FERRUM_MESH_CAPTURE_MODE", "iptables"),
            ("FERRUM_MESH_CAPTURE_UDP_ENABLED", "true"),
        ];
        if let Some(cidrs) = cidrs {
            vars.push(("FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS", cidrs));
        }
        let ops = admit(&parse(&vars).expect("config"));
        assert_eq!(
            env_value(sidecar(&ops), "FERRUM_ADMIN_BIND_ADDRESS"),
            bind,
            "{cidrs:?}"
        );
        let script = init_script(&ops);
        assert_eq!(
            (
                admin_port_excluded(script, "iptables"),
                admin_port_excluded(script, "ip6tables")
            ),
            (ipv4, ipv6),
            "{cidrs:?}:\n{script}"
        );
        assert!(
            !script.contains("-p udp --dport 9000 -j RETURN"),
            "the admin listener is TCP-only ({cidrs:?}):\n{script}"
        );
    }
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
        // Accepted by the capture CIDR check but not by the sidecar's strict
        // admin allowlist parser, so every injected sidecar would fail to start.
        "::ffff:10.42.0.0/16",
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
