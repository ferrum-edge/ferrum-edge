//! Integration coverage for the Kubernetes sidecar-injector admission webhook
//! (`FERRUM_MODE=injector`).
//!
//! These tests exercise the public `admission_response` surface from outside
//! the crate to confirm the hostile-input boundary behavior:
//!   - a mis-scoped webhook delivering a non-Pod object is admitted without a
//!     patch (never inject into unknown kinds);
//!   - a `dryRun` request returns the identical patch (no implied side effects);
//!   - a real core `v1` Pod is still injected (happy path).

use base64::Engine as _;
use ferrum_edge::capture::{
    CaptureMode, DEFAULT_TPROXY_MARK, DEFAULT_UDP_OUTBOUND_PORT, Ip6TablesMode,
};
use ferrum_edge::modes::injector::{
    ContainerResourceConfig, InjectorConfig, SecretKeyRef, admission_response,
};
use serde_json::{Value, json};

fn injector_config(capture_mode: CaptureMode) -> InjectorConfig {
    InjectorConfig {
        listen_addr: "127.0.0.1:9443".parse().expect("listen addr"),
        namespace: "default".to_string(),
        sidecar_image: "ferrum-edge:test-ebpf-tools".to_string(),
        sidecar_env: vec![(
            "FERRUM_DP_CP_GRPC_URLS".to_string(),
            "http://cp:50051".to_string(),
        )],
        jwt_secret_ref: Some(SecretKeyRef {
            name: "ferrum-edge-secrets".to_string(),
            key: "cp-dp-grpc-jwt-secret".to_string(),
        }),
        jwt_key_id: None,
        spire_agent_socket: None,
        sidecar_resources: ContainerResourceConfig {
            cpu_request: "25m".to_string(),
            memory_request: "64Mi".to_string(),
            cpu_limit: "250m".to_string(),
            memory_limit: "256Mi".to_string(),
        },
        init_resources: ContainerResourceConfig {
            cpu_request: "10m".to_string(),
            memory_request: "32Mi".to_string(),
            cpu_limit: "100m".to_string(),
            memory_limit: "128Mi".to_string(),
        },
        require_annotation: true,
        capture_mode,
        proxy_uid: Some(1337),
        exclude_outbound_ports: Vec::new(),
        exclude_inbound_ports: Vec::new(),
        include_outbound_cidrs: Vec::new(),
        exclude_outbound_cidrs: Vec::new(),
        ip6tables_mode: Ip6TablesMode::Auto,
        udp_capture_enabled: false,
        udp_outbound_port: DEFAULT_UDP_OUTBOUND_PORT,
        tproxy_mark: DEFAULT_TPROXY_MARK,
        udp_dns_capture_enabled: false,
        sidecar_metrics: None,
        trust_domain: "cluster.local".to_string(),
        tls_cert_path: None,
        tls_key_path: None,
        allow_plaintext: true,
        tls_handshake_timeout_seconds: 10,
        http_header_read_timeout_seconds: 10,
        admission_review_max_body_bytes: 4 * 1024 * 1024,
    }
}

fn pod_object() -> Value {
    json!({
        "metadata": {
            "labels": {"ferrum.io/mesh": "enabled"}
        },
        "spec": {
            "serviceAccountName": "api",
            "containers": [{"name": "app", "image": "app:test"}]
        }
    })
}

#[test]
fn admission_rejects_direct_root_proxy_uid_in_every_capture_mode() {
    let review = json!({
        "request": {
            "uid": "root-proxy",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "object": pod_object()
        }
    });
    for mode in [
        CaptureMode::Explicit,
        CaptureMode::Iptables,
        CaptureMode::Ebpf,
    ] {
        let mut config = injector_config(mode);
        config.proxy_uid = Some(0);
        let response = admission_response(review.to_string().as_bytes(), &config).unwrap();
        assert_eq!(response.pointer("/response/allowed"), Some(&json!(false)));
        assert!(response.pointer("/response/patch").is_none());
        assert!(
            response["response"]["status"]["message"]
                .as_str()
                .unwrap()
                .contains("proxy UID must be non-zero")
        );
    }
}

#[test]
fn admission_webhook_injects_core_v1_pod() {
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "pod-1",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": pod_object()
        }
    });
    let response = admission_response(
        review.to_string().as_bytes(),
        &injector_config(CaptureMode::Iptables),
    )
    .expect("admission response");

    assert_eq!(
        response.pointer("/response/allowed"),
        Some(&Value::Bool(true))
    );
    assert_eq!(response.pointer("/response/uid"), Some(&json!("pod-1")));
    assert_eq!(
        response.pointer("/response/patchType"),
        Some(&Value::String("JSONPatch".to_string()))
    );
    let patch = response
        .pointer("/response/patch")
        .and_then(Value::as_str)
        .expect("encoded patch");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(patch)
        .expect("base64 patch");
    let ops: Vec<Value> = serde_json::from_slice(&decoded).expect("json patch");
    assert!(
        ops.iter().any(|op| {
            op.get("path").and_then(Value::as_str) == Some("/spec/initContainers/0")
                && op
                    .get("value")
                    .and_then(|value| value.get("name"))
                    .and_then(Value::as_str)
                    == Some("ferrum-edge")
        }),
        "native sidecar must be inserted at initContainers[0]"
    );
    let sidecar = ops.iter().find_map(|op| {
        op.get("value")
            .filter(|value| value.get("name").and_then(Value::as_str) == Some("ferrum-edge"))
    });
    let sidecar = sidecar.expect("sidecar container");
    assert_eq!(
        sidecar.get("restartPolicy"),
        Some(&Value::String("Always".to_string())),
        "injected Ferrum must be a Kubernetes native sidecar so Jobs can complete"
    );
}

#[test]
fn admission_webhook_admits_non_pod_without_injection() {
    // A mis-scoped MutatingWebhookConfiguration routes a Deployment here.
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "deploy-1",
            "namespace": "payments",
            "kind": {"group": "apps", "version": "v1", "kind": "Deployment"},
            "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
            "object": {
                "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                "spec": {"template": {"spec": {"containers": []}}}
            }
        }
    });
    let response = admission_response(
        review.to_string().as_bytes(),
        &injector_config(CaptureMode::Iptables),
    )
    .expect("admission response");

    assert_eq!(
        response.pointer("/response/allowed"),
        Some(&Value::Bool(true)),
        "non-Pod objects must be admitted, never blocked"
    );
    assert_eq!(
        response.pointer("/response/patch"),
        None,
        "non-Pod objects must never be patched"
    );
    assert_eq!(response.pointer("/response/patchType"), None);
}

#[test]
fn admission_webhook_dry_run_returns_identical_patch() {
    let make_review = |dry_run: bool| {
        json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "pod-1",
                "namespace": "payments",
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "dryRun": dry_run,
                "object": pod_object()
            }
        })
    };
    let config = injector_config(CaptureMode::Iptables);

    let live = admission_response(make_review(false).to_string().as_bytes(), &config)
        .expect("live response");
    let dry = admission_response(make_review(true).to_string().as_bytes(), &config)
        .expect("dry response");

    assert_eq!(live.pointer("/response/allowed"), Some(&Value::Bool(true)));
    assert_eq!(dry.pointer("/response/allowed"), Some(&Value::Bool(true)));
    assert_eq!(
        live.pointer("/response/patch"),
        dry.pointer("/response/patch"),
        "dryRun must not alter the computed patch"
    );
    assert!(dry.pointer("/response/patch").is_some());
}

/// Decode the JSON patch a `CaptureMode::Iptables` injection produces for
/// `pod`, with `mutate` applied to the injector config first.
fn injected_patch_ops(pod: Value, mutate: impl FnOnce(&mut InjectorConfig)) -> Vec<Value> {
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "pod-capture",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": pod
        }
    });
    let mut config = injector_config(CaptureMode::Iptables);
    mutate(&mut config);
    let response =
        admission_response(review.to_string().as_bytes(), &config).expect("admission response");
    let patch = response
        .pointer("/response/patch")
        .and_then(Value::as_str)
        .expect("encoded patch");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(patch)
        .expect("base64 patch");
    serde_json::from_slice(&decoded).expect("json patch")
}

fn init_container_script(ops: &[Value]) -> String {
    ops.iter()
        .filter_map(|op| op.get("value"))
        .find(|value| value.pointer("/name").and_then(Value::as_str) == Some("ferrum-edge-init"))
        .and_then(|value| value.pointer("/args/0"))
        .and_then(Value::as_str)
        .expect("the iptables init container renders a capture script")
        .to_string()
}

fn sidecar_env_value<'a>(ops: &'a [Value], name: &str) -> Option<&'a str> {
    ops.iter()
        .filter_map(|op| op.get("value"))
        .find(|value| value.pointer("/name").and_then(Value::as_str) == Some("ferrum-edge"))
        .and_then(|value| value.pointer("/env"))
        .and_then(Value::as_array)
        .and_then(|env| {
            env.iter()
                .find(|entry| entry.pointer("/name").and_then(Value::as_str) == Some(name))
        })
        .and_then(|entry| entry.pointer("/value"))
        .and_then(Value::as_str)
}

/// Issue #7852: with UDP capture on, the injected init script lets DNS through
/// (queries and conntrack-established replies), and
/// `FERRUM_MESH_CAPTURE_UDP_DNS_ENABLED` keeps it captured without narrowing
/// any other capture.
#[test]
fn injected_udp_capture_lets_dns_through_unless_dns_capture_is_enabled() {
    let ops = injected_patch_ops(pod_object(), |config| config.udp_capture_enabled = true);
    let script = init_container_script(&ops);
    for rule in [
        "-A FERRUM_MESH_UDP_OUTBOUND -p udp --dport 53 -j RETURN",
        "-A FERRUM_MESH_UDP_OUTPUT_MARK -p udp --dport 53 -j RETURN",
        "-A FERRUM_MESH_UDP_INBOUND -p udp --sport 53 -m conntrack --ctstate ESTABLISHED -j RETURN",
    ] {
        assert!(script.contains(rule), "missing {rule}:\n{script}");
    }

    let ops = injected_patch_ops(pod_object(), |config| {
        config.udp_capture_enabled = true;
        config.udp_dns_capture_enabled = true;
    });
    let script = init_container_script(&ops);
    assert!(!script.contains("--dport 53 -j RETURN"), "{script}");
    assert!(!script.contains("--sport 53"), "{script}");
    assert!(
        script.contains("-A FERRUM_MESH_UDP_OUTBOUND -p udp -d 0.0.0.0/0 -m addrtype ! --dst-type LOCAL -j TPROXY")
            || script.contains("-A FERRUM_MESH_UDP_OUTBOUND -p udp -m addrtype ! --dst-type LOCAL -j TPROXY"),
        "the opt-in must not narrow the UDP catch-all:\n{script}"
    );
}

/// Issue #4276: the rendered init script must RETURN locally destined traffic
/// before any outbound REDIRECT, or every intra-pod `127.0.0.1` connection in a
/// multi-container pod is hairpinned into the mesh outbound proxy.
#[test]
fn injected_init_script_returns_local_traffic_before_the_outbound_redirect() {
    let ops = injected_patch_ops(pod_object(), |_| {});
    let script = init_container_script(&ops);

    let local_return = script
        .find("-I FERRUM_MESH_OUTBOUND 1 -m addrtype --dst-type LOCAL -j RETURN")
        .expect("default injection must carry the loopback/self RETURN");
    let redirect = script
        .find("-A FERRUM_MESH_OUTBOUND -p tcp -d 0.0.0.0/0 -j REDIRECT")
        .or_else(|| script.find("-A FERRUM_MESH_OUTBOUND -p tcp -j REDIRECT"))
        .expect("default injection must carry the outbound catch-all REDIRECT");
    assert!(
        local_return < redirect,
        "the RETURN must precede the REDIRECT — once REDIRECT fires the chain returns:\n{script}"
    );
}

/// Issue #4271: the sidecar must learn that `ip6tables` REDIRECT rules exist, or
/// it plans an IPv4-only capture listener and every captured IPv6 connection is
/// refused while the pod reports ready.
#[test]
fn injected_sidecar_learns_when_ipv6_capture_rules_are_installed() {
    // Inbound IPv6 capture is the default, and an IPv4-only outbound list does
    // not turn it off.
    for include in [vec![], vec!["10.0.0.0/8".to_string()]] {
        let label = format!("outbound ranges {include:?}");
        let ops = injected_patch_ops(pod_object(), |config| {
            config.include_outbound_cidrs = include;
        });
        let script = init_container_script(&ops);
        for rule in [
            "ip6tables -t nat -w 5 -A FERRUM_MESH_INBOUND -p tcp -j REDIRECT --to-ports 15006",
            "ip6tables -t nat -w 5 -A PREROUTING -p tcp -j FERRUM_MESH_INBOUND",
        ] {
            assert!(script.contains(rule), "{label}: missing {rule}:\n{script}");
        }
        assert_eq!(
            sidecar_env_value(&ops, "FERRUM_MESH_CAPTURE_IPV6_ENABLED"),
            Some("true"),
            "{label}"
        );
        assert_eq!(
            sidecar_env_value(&ops, "FERRUM_MESH_IP6TABLES_ENABLED"),
            None,
            "{label}"
        );
    }

    // The opt-out reaches both halves: no rules, and a sidecar that plans no
    // IPv6 listener although its capture mode is iptables.
    let opted_out = injected_patch_ops(pod_object(), |config| {
        config.ip6tables_mode = Ip6TablesMode::Disabled;
    });
    assert!(!init_container_script(&opted_out).contains("ip6tables"));
    assert_eq!(
        sidecar_env_value(&opted_out, "FERRUM_MESH_CAPTURE_IPV6_ENABLED"),
        None
    );
    assert_eq!(
        sidecar_env_value(&opted_out, "FERRUM_MESH_IP6TABLES_ENABLED"),
        Some("false")
    );

    // Explicit capture mode installs no rules, so it says nothing about IPv6.
    let explicit = injected_patch_ops(pod_object(), |config| {
        config.capture_mode = CaptureMode::Explicit;
    });
    for name in [
        "FERRUM_MESH_CAPTURE_IPV6_ENABLED",
        "FERRUM_MESH_IP6TABLES_ENABLED",
    ] {
        assert_eq!(sidecar_env_value(&explicit, name), None, "{name}");
    }

    let dual_stack = injected_patch_ops(pod_object(), |config| {
        config.include_outbound_cidrs = vec!["0.0.0.0/0".to_string(), "fd00::/8".to_string()];
    });
    let script = init_container_script(&dual_stack);
    assert!(
        script.contains("ip6tables"),
        "an IPv6 include CIDR must render ip6tables rules:\n{script}"
    );
    assert_eq!(
        sidecar_env_value(&dual_stack, "FERRUM_MESH_CAPTURE_IPV6_ENABLED"),
        Some("true"),
        "the sidecar must be told to plan IPv6-capable capture listeners"
    );
    // The ip6tables fan-out carries the same loopback/self RETURN, and it still
    // precedes that family's REDIRECT.
    let v6_return = script
        .find(
            "ip6tables -t nat -w 5 -I FERRUM_MESH_OUTBOUND 1 -m addrtype --dst-type LOCAL -j RETURN",
        )
        .expect("the ip6tables chain must carry the loopback/self RETURN too");
    let v6_redirect = script
        .find("ip6tables -t nat -w 5 -A FERRUM_MESH_OUTBOUND -p tcp -d fd00::/8 -j REDIRECT")
        .expect("the ip6tables chain must carry the IPv6 include REDIRECT");
    assert!(
        v6_return < v6_redirect,
        "the ip6tables RETURN must precede the ip6tables REDIRECT:\n{script}"
    );
}

fn admission_denied_message(pod: Value) -> String {
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "pod-denied",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": pod
        }
    });
    let response = admission_response(
        review.to_string().as_bytes(),
        &injector_config(CaptureMode::Iptables),
    )
    .expect("admission response");
    assert_eq!(
        response.pointer("/response/allowed"),
        Some(&Value::Bool(false)),
        "admission must fail closed rather than emit a captured-probe patch"
    );
    response
        .pointer("/response/status/message")
        .and_then(Value::as_str)
        .expect("denial message")
        .to_string()
}

/// Issues #4431 / #4533: kubelet application probes are REWRITTEN to the
/// sidecar's own probe port and re-run against loopback. No application port
/// is excluded from inbound capture — a destination-port-wide `RETURN` for an
/// app port would also let ordinary Service / Pod-IP traffic bypass the mesh.
#[test]
fn admission_rewrites_application_probes_to_the_sidecar_probe_port() {
    let pod = json!({
        "metadata": {
            "labels": {"ferrum.io/mesh": "enabled"}
        },
        "spec": {
            "serviceAccountName": "api",
            "containers": [{
                "name": "app",
                "image": "app:test",
                "ports": [{"containerPort": 8080, "name": "http"}],
                "livenessProbe": {
                    "httpGet": {"path": "/livez", "port": "http"}
                },
                "readinessProbe": {
                    "grpc": {"port": 9090}
                },
                "startupProbe": {
                    "exec": {"command": ["true"]}
                }
            }]
        }
    });
    // Both address families are captured by default, and the sidecar binds the
    // probe port in both.
    let ops = injected_patch_ops(pod, |_| {});

    for (path, expected_probe_path) in [
        (
            "/spec/containers/0/livenessProbe",
            "/app-probe/app/livenessProbe",
        ),
        (
            "/spec/containers/0/readinessProbe",
            "/app-probe/app/readinessProbe",
        ),
    ] {
        let rewritten = ops
            .iter()
            .find(|op| op.pointer("/path").and_then(Value::as_str) == Some(path))
            .and_then(|op| op.get("value"))
            .unwrap_or_else(|| panic!("no rewrite emitted for {path}"));
        assert_eq!(
            rewritten.pointer("/httpGet/path").and_then(Value::as_str),
            Some(expected_probe_path)
        );
        assert_eq!(
            rewritten.pointer("/httpGet/port").and_then(Value::as_u64),
            Some(15020)
        );
    }
    assert!(
        !ops.iter()
            .any(|op| op.pointer("/path").and_then(Value::as_str)
                == Some("/spec/containers/0/startupProbe")),
        "exec probes are not captured and must not be rewritten"
    );

    // The originals — with the named port resolved — reach the sidecar.
    let recorded = sidecar_env_value(&ops, "FERRUM_MESH_APP_PROBES").expect("recorded probes");
    let recorded: Value = serde_json::from_str(recorded).expect("probe JSON");
    assert_eq!(
        recorded["app/livenessProbe"]["httpGet"]["port"]
            .as_u64()
            .expect("resolved named port"),
        8080
    );
    assert_eq!(
        recorded["app/readinessProbe"]["grpc"]["port"]
            .as_u64()
            .expect("grpc probe port"),
        9090,
        "a gRPC probe port is a real TCP port kubelet dials, and is rewritten like any other"
    );
    assert_eq!(
        sidecar_env_value(&ops, "FERRUM_MESH_APP_PROBE_PORT"),
        Some("15020")
    );

    let script = init_container_script(&ops);
    for binary in ["iptables", "ip6tables"] {
        assert!(
            script.contains(&format!(
                "{binary} -t nat -w 5 -A FERRUM_MESH_INBOUND -p tcp --dport 15020 -j RETURN"
            )),
            "the sidecar's own TCP probe port must be excluded by {binary}:\n{script}"
        );
        assert!(
            script.contains(&format!(
                "{binary} -t filter -w 5 -A FERRUM_MESH_PORT_OWNER -p tcp --sport 15020 \
                 -m owner --socket-exists ! --uid-owner 1337 -j DROP"
            )),
            "an uncaptured port must be reserved for the proxy uid by {binary}:\n{script}"
        );
    }
    assert!(
        !script.contains("-p udp --dport 15020 -j RETURN"),
        "the TCP-only probe server must not create a UDP capture bypass:\n{script}"
    );
    for port in [8080, 9090] {
        assert!(
            !script.contains(&format!("--dport {port} -j RETURN")),
            "application port {port} must stay captured:\n{script}"
        );
    }
}

#[test]
fn admission_keeps_unowned_pre_rewritten_probe_port_captured() {
    // A probe that merely LOOKS rewritten — the sidecar's path shape on the
    // probe port, but no recorded original for the sidecar to serve — must not
    // unlock the probe-port exclusion: nothing in the sidecar will answer on
    // 15020, so an application that binds it would sit outside mesh capture.
    let pod = json!({
        "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
        "spec": {
            "serviceAccountName": "api",
            "containers": [{
                "name": "app",
                "image": "app:test",
                "readinessProbe": {
                    "httpGet": {
                        "path": "/app-probe/app/readinessProbe",
                        "port": 15020
                    }
                }
            }]
        }
    });
    let ops = injected_patch_ops(pod, |_| {});

    assert_eq!(sidecar_env_value(&ops, "FERRUM_MESH_APP_PROBES"), None);
    assert_eq!(sidecar_env_value(&ops, "FERRUM_MESH_APP_PROBE_PORT"), None);
    let script = init_container_script(&ops);
    assert!(
        !script.contains("--dport 15020 -j RETURN") && !script.contains("--sport 15020"),
        "an application may own an unregistered probe port, so it must stay captured:\n{script}"
    );
}

#[test]
fn admission_rejects_unresolved_named_probe_port() {
    let pod = json!({
        "metadata": {
            "labels": {"ferrum.io/mesh": "enabled"}
        },
        "spec": {
            "serviceAccountName": "api",
            "containers": [{
                "name": "app",
                "image": "app:test",
                "livenessProbe": {
                    "httpGet": {"path": "/livez", "port": "metrics"}
                }
            }]
        }
    });
    let message = admission_denied_message(pod);
    assert!(
        message.contains("names port \"metrics\""),
        "denial must name the unresolved probe port: {message}"
    );
}

#[test]
fn iptables_injection_requires_a_tools_image_before_emitting_any_patch() {
    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "tools-image-contract",
            "namespace": "payments",
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "object": pod_object()
        }
    });
    let body = review.to_string();
    let digest = format!("sha256:{}", "a".repeat(64));
    for image in [
        "ferrumedge/ferrum-edge:0.9.3".to_string(),
        "ferrumedge/ferrum-edge:0.9.3-ebpf".to_string(),
        "registry:5000/team/ferrum-edge:custom".to_string(),
        "registry:5000/team/ferrum-edge-ebpf-tools".to_string(),
        format!("ferrumedge/ferrum-edge@{digest}"),
        format!("ferrumedge/ferrum-edge:0.9.3@{digest}"),
    ] {
        let mut config = injector_config(CaptureMode::Iptables);
        config.sidecar_image = image.clone();
        let response = admission_response(body.as_bytes(), &config).unwrap();
        assert_eq!(response["response"]["allowed"], false, "{image}");
        assert_eq!(response["response"]["uid"], "tools-image-contract");
        assert_eq!(response["response"]["status"]["code"], 400);
        assert!(
            response["response"]["status"]["message"]
                .as_str()
                .unwrap()
                .contains("-ebpf-tools")
        );
        assert!(response["response"].get("patch").is_none());
        assert!(response["response"].get("patchType").is_none());

        // A non-shell capture mode still accepts the same image reference.
        for mode in [CaptureMode::Explicit, CaptureMode::Ebpf] {
            config.capture_mode = mode;
            let response = admission_response(body.as_bytes(), &config).unwrap();
            assert_eq!(response["response"]["allowed"], true, "{mode:?}: {image}");
            assert!(response["response"].get("patch").is_some());
        }
    }

    for image in [
        "ferrumedge/ferrum-edge:0.9.3-ebpf-tools".to_string(),
        format!("registry:5000/team/ferrum-edge:custom-ebpf-tools@{digest}"),
    ] {
        let mut config = injector_config(CaptureMode::Iptables);
        config.sidecar_image = image.clone();
        let response = admission_response(body.as_bytes(), &config).unwrap();
        assert_eq!(response["response"]["allowed"], true);
        let patch = base64::engine::general_purpose::STANDARD
            .decode(response["response"]["patch"].as_str().unwrap())
            .unwrap();
        let patches: Vec<Value> = serde_json::from_slice(&patch).unwrap();
        for path in ["/spec/initContainers/0", "/spec/initContainers/1"] {
            let operation = patches.iter().find(|patch| patch["path"] == path).unwrap();
            let container = &operation["value"];
            assert_eq!(container["image"], image);
            if path == "/spec/initContainers/1" {
                assert_eq!(container["command"], json!(["/bin/sh", "-c"]));
            }
        }
    }
}
