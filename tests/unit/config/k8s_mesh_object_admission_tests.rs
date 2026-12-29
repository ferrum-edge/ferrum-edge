//! A translated mesh object that data planes would refuse is refused on its
//! own.
//!
//! A mesh data plane validates its slice as one unit, so one object the
//! translator accepted and the data plane refuses used to hold back every other
//! object's configuration on every data plane that could see it. The translator
//! now runs the data plane's checks per object. These tests drive the
//! reconciler's translation (`translate_k8s_objects_collecting_skips`), build
//! the slices data planes subscribe to, and prepare them as a data plane does.

use std::collections::HashMap;

use ferrum_edge::config::types::{GatewayConfig, Proxy, Upstream};
use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, EnvConfig, OperatingMode};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslation,
    K8sTranslationOptions, translate_k8s_objects_collecting_skips,
    translate_k8s_objects_collecting_skips_with_pass_count,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::istio_status::plan_istio_status_updates;
use ferrum_edge::modes::mesh::config::{
    MeshConfig, MeshPolicy, MeshRule, PolicyAction, PolicyScope, PolicyTargetAttachment,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, prepare_gateway_config_from_mesh_slice,
    publish_gateway_egress_policy, publish_gateway_reserved_ports,
};
use serde_json::{Value, json};

use crate::unit::env_lock::EnvGuard;

const NETWORKING: &str = "networking.istio.io/v1";
const SECURITY: &str = "security.istio.io/v1";

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(Vec::new())
}

fn object(api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{kind}-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            ..K8sMetadata::default()
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn external_service_entry(namespace: &str, name: &str, host: &str, spec: Value) -> K8sObject {
    let mut full = json!({
        "hosts": [host],
        "location": "MESH_EXTERNAL",
        "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}]
    });
    for (field, value) in spec.as_object().expect("spec object") {
        full[field] = value.clone();
    }
    object(NETWORKING, "ServiceEntry", namespace, name, full)
}

/// Objects of another namespace that must keep publishing.
fn healthy_objects() -> Vec<K8sObject> {
    vec![
        external_service_entry(
            "payments",
            "healthy-api",
            "api.example.com",
            json!({"resolution": "STATIC", "endpoints": [{"address": "192.0.2.10"}]}),
        ),
        object(
            SECURITY,
            "AuthorizationPolicy",
            "payments",
            "healthy-policy",
            json!({
                "action": "DENY",
                "rules": [{"to": [{"operation": {"paths": ["/internal"]}}]}]
            }),
        ),
    ]
}

fn translate(
    objects: &[K8sObject],
) -> (K8sTranslation, HashMap<K8sResourceKey, K8sTranslateError>) {
    translate_k8s_objects_collecting_skips(objects, options()).expect("translation completes")
}

fn mesh(config: &GatewayConfig) -> &MeshConfig {
    config.mesh.as_deref().expect("mesh is published")
}

/// Runtime of one data plane. The caller holds the environment lock.
fn runtime(topology: MeshTopology, namespace: &str) -> MeshRuntimeConfig {
    let mut runtime = MeshRuntimeConfig::from_env_config(&EnvConfig {
        mode: OperatingMode::Mesh,
        dp_cp_grpc_urls: vec!["http://127.0.0.1:1".to_string()],
        ..EnvConfig::default()
    })
    .expect("mesh runtime");
    runtime.topology = topology;
    runtime.namespace = namespace.to_string();
    runtime.egress_stream_enabled = true;
    runtime
}

/// Build the slice a data plane subscribes to and prepare it as that data
/// plane does.
fn prepare(config: &GatewayConfig, runtime: &MeshRuntimeConfig) -> GatewayConfig {
    let slice = MeshSlice::from_gateway_config(config, runtime.mesh_slice_request());
    prepare_gateway_config_from_mesh_slice(&slice, runtime)
        .unwrap_or_else(|error| panic!("the data plane must accept its slice: {error}"))
}

/// The host-routed (HTTP-family) proxy of `host`.
fn proxy_for_host<'a>(config: &'a GatewayConfig, host: &str) -> &'a Proxy {
    config
        .proxies
        .iter()
        .find(|proxy| {
            proxy.listen_port.is_none() && proxy.hosts.iter().any(|candidate| candidate == host)
        })
        .unwrap_or_else(|| panic!("a proxy must serve {host}"))
}

fn targets(config: &GatewayConfig, proxy: &Proxy) -> Vec<(String, u16)> {
    let id = proxy.upstream_id.as_deref().expect("upstream-backed proxy");
    let upstream: &Upstream = config
        .upstreams
        .iter()
        .find(|upstream| upstream.id == id)
        .expect("the proxy's upstream exists");
    let mut targets: Vec<_> = upstream
        .targets
        .iter()
        .map(|target| (target.host.clone(), target.port))
        .collect();
    targets.sort();
    targets
}

/// One object per kind that translates field by field and still fails the data
/// plane's own checks, with a fragment of the reason its status must carry.
fn refused_objects() -> Vec<(K8sObject, &'static str)> {
    vec![
        (
            external_service_entry(
                "apps",
                "blank-endpoint",
                "blank.example.com",
                json!({"resolution": "STATIC", "endpoints": [{"address": "  "}]}),
            ),
            "endpoints[0].address",
        ),
        (
            external_service_entry(
                "apps",
                "endpoints-without-resolution",
                "none.example.com",
                json!({"resolution": "NONE", "endpoints": [{"address": "192.0.2.20"}]}),
            ),
            "endpoints are only valid when resolution is static or dns",
        ),
        (
            object(
                SECURITY,
                "AuthorizationPolicy",
                "apps",
                "broken-principal",
                json!({
                    "action": "ALLOW",
                    "rules": [{"from": [{"source": {"principals": ["cluster.local/ns/[a-"]}}]}]
                }),
            ),
            "is not a valid glob",
        ),
        (
            object(
                SECURITY,
                "AuthorizationPolicy",
                "apps",
                "broken-exclusion",
                json!({
                    "action": "ALLOW",
                    "rules": [{"from": [{"source": {"notNamespaces": ["team-?"]}}]}]
                }),
            ),
            "source_negation.not_namespace_patterns[0]",
        ),
        (
            object(
                SECURITY,
                "AuthorizationPolicy",
                "apps",
                "broken-method",
                json!({
                    "action": "DENY",
                    "rules": [{"to": [{"operation": {"methods": ["P*T"]}}]}]
                }),
            ),
            "is not a valid method pattern",
        ),
        (
            object(
                SECURITY,
                "AuthorizationPolicy",
                "apps",
                "path-template",
                json!({
                    "action": "ALLOW",
                    "rules": [{"to": [{"operation": {"notPaths": ["/tenants/{*}/admin"]}}]}]
                }),
            ),
            "is not a valid path pattern",
        ),
        (
            object(
                SECURITY,
                "RequestAuthentication",
                "apps",
                "unusable-keys",
                json!({"jwtRules": [{"issuer": "https://issuer.example.com", "jwks": "{}"}]}),
            ),
            "`provider[0].jwks`",
        ),
        (
            object(
                NETWORKING,
                "Sidecar",
                "apps",
                "broken-egress",
                json!({"egress": [{"hosts": ["apps/reviews/extra"]}]}),
            ),
            "is not a valid Sidecar host pattern",
        ),
        (
            object(
                NETWORKING,
                "WorkloadEntry",
                "apps",
                "blank-address",
                json!({"address": "  ", "service": "vm"}),
            ),
            "addresses[0]",
        ),
        (
            object(
                NETWORKING,
                "DestinationRule",
                "apps",
                "blank-subset",
                json!({
                    "host": "reviews.apps.svc.cluster.local",
                    "subsets": [{"name": "  ", "labels": {"version": "v1"}}]
                }),
            ),
            "subsets[0].name",
        ),
        (
            object(
                NETWORKING,
                "VirtualService",
                "apps",
                "unprovable-origin",
                json!({
                    "hosts": ["cors.example.com"],
                    "http": [{
                        "route": [{"destination": {
                            "host": "reviews.apps.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {
                            "allowOrigins": [{"regex": "^https://[a-z]{2,}\\.com$"}],
                            "allowCredentials": true
                        }
                    }]
                }),
            ),
            "effectively universal",
        ),
    ]
}

#[test]
fn an_object_data_planes_would_refuse_is_refused_alone() {
    let _env = EnvGuard::new(&[]);
    for (refused, reason) in refused_objects() {
        let label = format!("{} {}", refused.kind, refused.metadata.name);
        let mut objects = healthy_objects();
        objects.push(refused.clone());
        let (translation, skipped) = translate(&objects);

        assert_eq!(skipped.len(), 1, "{label}: only it is refused: {skipped:?}");
        let (key, error) = skipped.iter().next().expect("one refusal");
        assert_eq!(
            (key.kind.as_str(), key.namespace.as_str(), key.name.as_str()),
            (
                refused.kind.as_str(),
                "apps",
                refused.metadata.name.as_str()
            )
        );
        let K8sTranslateError::InvalidResource { message, .. } = error else {
            panic!("{label}: must be refused as an invalid resource: {error:?}");
        };
        assert!(message.contains(reason), "{label}: got {message}");

        let published = mesh(&translation.config);
        assert!(
            published
                .service_entries
                .iter()
                .any(|entry| entry.name == "healthy-api")
                && published
                    .mesh_policies
                    .iter()
                    .any(|policy| policy.name == "healthy-policy"),
            "{label}: the healthy objects must still publish"
        );
        assert_eq!(
            translation.config.validate_mesh_fields(),
            Vec::<String>::new(),
            "{label}: whatever is published must pass the data plane's validation"
        );
        for namespace in ["payments", "apps"] {
            for topology in [MeshTopology::Sidecar, MeshTopology::EgressGateway] {
                prepare(&translation.config, &runtime(topology, namespace));
            }
        }
    }
}

/// The patterns of every `to[]` entry are checked, also beside an entry without
/// constraints and in either order.
#[test]
fn an_unconstrained_operation_does_not_hide_an_invalid_sibling() {
    for (field, value, reason) in [
        ("methods", "P*T", "is not a valid method pattern"),
        ("notMethods", "GET POST", "is not a valid method pattern"),
        ("paths", "/tenants/{*}/admin", "is not a valid path pattern"),
        ("notPaths", "/a{b", "is not a valid path pattern"),
        (
            "hosts",
            "api.example.com:http",
            "is not a valid host pattern",
        ),
        (
            "notHosts",
            "api.example.com:http",
            "is not a valid host pattern",
        ),
    ] {
        let mut operation = json!({});
        operation[field] = json!([value]);
        let invalid = json!({"operation": operation});
        let unconstrained = json!({"operation": {}});
        for (index, to) in [
            (0, json!([invalid, unconstrained])),
            (1, json!([unconstrained, invalid])),
        ] {
            let policy = object(
                SECURITY,
                "AuthorizationPolicy",
                "apps",
                "siblings",
                json!({"action": "DENY", "rules": [{"to": to}]}),
            );
            let (_, skipped) = translate(&[policy]);
            let message = skipped
                .values()
                .next()
                .unwrap_or_else(|| panic!("{field} at {index} must be refused"))
                .to_string();
            assert!(
                message.contains(&format!("rules[].to[{index}].operation.{field}[0] "))
                    && message.contains(reason),
                "{field} at {index}: got {message}"
            );
        }
    }
}

#[test]
fn every_refused_object_reports_why_and_its_neighbours_stay_accepted() {
    let mut objects = healthy_objects();
    let refused = refused_objects();
    objects.extend(refused.iter().map(|(object, _)| object.clone()));

    let updates = plan_istio_status_updates(&objects, options());
    let accepted = |object: &K8sObject| {
        let update = updates
            .iter()
            .find(|update| {
                update.kind == object.kind
                    && update.namespace == object.metadata.namespace
                    && update.name == object.metadata.name
            })
            .unwrap_or_else(|| panic!("status for {}", object.metadata.name));
        let condition = update.status["conditions"]
            .as_array()
            .expect("conditions")
            .iter()
            .find(|condition| condition["type"] == "FerrumAccepted")
            .expect("FerrumAccepted condition");
        (
            condition["status"].as_str().unwrap_or_default().to_string(),
            condition["message"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    };

    for (object, reason) in &refused {
        let (status, message) = accepted(object);
        assert_eq!(status, "False", "{}: {message}", object.metadata.name);
        assert!(
            message.contains(reason),
            "{}: got {message}",
            object.metadata.name
        );
    }
    for object in healthy_objects() {
        let (status, message) = accepted(&object);
        assert_eq!(status, "True", "{}: {message}", object.metadata.name);
    }
}

/// Every refusal of one check is collected in one pass, so the number of
/// translation passes does not grow with the number of refused objects.
#[test]
fn the_number_of_passes_does_not_follow_the_number_of_refused_objects() {
    let passes = |count: usize| {
        let mut objects = healthy_objects();
        for index in 0..count {
            objects.push(external_service_entry(
                "apps",
                &format!("blank-{index}"),
                &format!("blank-{index}.example.com"),
                json!({"resolution": "STATIC", "endpoints": [{"address": " "}]}),
            ));
            objects.push(object(
                NETWORKING,
                "Sidecar",
                &format!("team-{index}"),
                "broken-egress",
                json!({"egress": [{"hosts": ["a/b/c"]}]}),
            ));
        }
        let (_, skipped, passes) =
            translate_k8s_objects_collecting_skips_with_pass_count(&objects, options())
                .expect("translation completes");
        assert_eq!(skipped.len(), count * 2);
        passes
    };
    assert_eq!(passes(1), passes(40));
}

/// A refused Sidecar is published as "block all egress": the hosts it could not
/// express must neither be served nor travel to the data plane.
#[test]
fn a_refused_sidecar_is_published_without_its_egress_hosts() {
    let mut objects = healthy_objects();
    objects.push(object(
        NETWORKING,
        "Sidecar",
        "apps",
        "broken-egress",
        json!({"egress": [{"hosts": ["apps/*", "apps/reviews/extra"]}]}),
    ));
    let (translation, _) = translate(&objects);
    let sidecar = mesh(&translation.config)
        .sidecars
        .iter()
        .find(|sidecar| sidecar.name == "broken-egress")
        .expect("a refused Sidecar keeps its fail-closed marker");
    assert!(!sidecar.egress_inherits_defaults);
    assert!(sidecar.egress.is_empty(), "{:?}", sidecar.egress);
}

fn dns_service_entry_with_endpoints() -> K8sObject {
    external_service_entry(
        "apps",
        "regional-api",
        "regional.example.com",
        json!({
            "resolution": "DNS",
            "ports": [
                {"number": 80, "name": "http", "protocol": "HTTP"},
                {"number": 5432, "name": "db", "protocol": "TCP"},
                {"number": 5353, "name": "lookup", "protocol": "UDP"}
            ],
            "endpoints": [
                {
                    "address": "EU.origin.example.net",
                    "ports": {"http": 8080, "db": 6432, "lookup": 5300}
                },
                {"address": "us.origin.example.net"}
            ]
        }),
    )
}

#[test]
fn a_dns_service_entry_is_dialed_at_its_declared_endpoints() {
    let _env = EnvGuard::new(&[]);
    let mut objects = healthy_objects();
    objects.push(dns_service_entry_with_endpoints());
    let (translation, skipped) = translate(&objects);
    assert!(
        skipped.is_empty(),
        "DNS with endpoints is valid: {skipped:?}"
    );
    assert_eq!(
        translation.config.validate_mesh_fields(),
        Vec::<String>::new()
    );

    prepare(
        &translation.config,
        &runtime(MeshTopology::Sidecar, "payments"),
    );
    let gateway = prepare(
        &translation.config,
        &runtime(MeshTopology::EgressGateway, "payments"),
    );
    assert_eq!(
        targets(&gateway, proxy_for_host(&gateway, "regional.example.com")),
        vec![
            ("eu.origin.example.net".to_string(), 8080),
            ("us.origin.example.net".to_string(), 80),
        ]
    );
    let stream = gateway
        .proxies
        .iter()
        .find(|proxy| proxy.listen_port == Some(5432))
        .expect("the TCP port has a stream listener");
    assert_eq!(
        targets(&gateway, stream),
        vec![
            ("eu.origin.example.net".to_string(), 6432),
            ("us.origin.example.net".to_string(), 5432),
        ]
    );
    let udp: Vec<_> = mesh(&gateway)
        .egress_udp_destinations
        .iter()
        .filter(|destination| destination.service_entry == "regional-api")
        .collect();
    assert_eq!(
        udp.iter()
            .map(|destination| (destination.host.as_str(), destination.port))
            .collect::<Vec<_>>(),
        vec![("regional.example.com", 5353)],
        "an endpoint name is where the host resolves to, not an authority of its own"
    );
    assert_eq!(
        udp[0]
            .dial_endpoints
            .iter()
            .map(|endpoint| (endpoint.host.as_str(), endpoint.port))
            .collect::<Vec<_>>(),
        vec![
            ("eu.origin.example.net", 5300),
            ("us.origin.example.net", 5353)
        ]
    );
}

/// Clears the published gateway state on drop. Held under the environment
/// lock, which serializes the tests of this file that publish it.
struct PublishedGatewayState;

impl Drop for PublishedGatewayState {
    fn drop(&mut self) {
        publish_gateway_reserved_ports(Default::default());
        publish_gateway_egress_policy(BackendEgressPolicy::unrestricted());
    }
}

/// The stream-proxy validator refuses a listener on one of the gateway's own
/// ports for the whole slice, so the egress gateway leaves out that one entry.
#[test]
fn a_service_entry_on_a_gateway_port_is_skipped_alone() {
    let _env = EnvGuard::new(&[]);
    let _published = PublishedGatewayState;
    publish_gateway_reserved_ports([19_443].into_iter().collect());

    let stream = |name: &str, port: u16| {
        external_service_entry(
            "apps",
            name,
            &format!("{name}.example.com"),
            json!({
                "resolution": "DNS",
                "ports": [{"number": port, "name": "tcp", "protocol": "TCP"}]
            }),
        )
    };
    let mut objects = healthy_objects();
    objects.push(stream("on-gateway-port", 19_443));
    objects.push(stream("on-free-port", 19_444));
    let (translation, skipped) = translate(&objects);
    assert!(skipped.is_empty(), "{skipped:?}");

    let gateway = prepare(
        &translation.config,
        &runtime(MeshTopology::EgressGateway, "payments"),
    );
    let ports: Vec<_> = gateway
        .proxies
        .iter()
        .filter_map(|proxy| proxy.listen_port)
        .collect();
    assert!(!ports.contains(&19_443), "{ports:?}");
    assert!(ports.contains(&19_444), "{ports:?}");
    proxy_for_host(&gateway, "api.example.com");
}

/// A data plane sees only part of the inventory: a policy that names a Service
/// outside its slice applies to nothing there, and refuses nothing.
#[test]
fn a_policy_target_outside_the_slice_does_not_refuse_the_slice() {
    let _env = EnvGuard::new(&[]);
    let slice = MeshSlice {
        namespace: "apps".to_string(),
        mesh_policies: vec![MeshPolicy {
            name: "waypoint-policy".to_string(),
            namespace: "apps".to_string(),
            scope: PolicyScope::TargetRefs {
                attachments: vec![PolicyTargetAttachment::Service {
                    namespace: "apps".to_string(),
                    name: "not-in-this-slice".to_string(),
                }],
            },
            rules: vec![MeshRule {
                action: PolicyAction::Deny,
                ..MeshRule::default()
            }],
        }],
        ..MeshSlice::default()
    };
    prepare_gateway_config_from_mesh_slice(&slice, &runtime(MeshTopology::Sidecar, "apps"))
        .expect("a target this data plane cannot see must not refuse its slice");

    // The complete configuration is where a missing target is an error.
    let complete = MeshConfig {
        mesh_policies: slice.mesh_policies,
        ..MeshConfig::default()
    };
    assert!(
        complete
            .validate()
            .iter()
            .any(|error| error.contains("was not found in services"))
    );
    assert_eq!(complete.validate_slice(), Vec::<String>::new());
}

/// Only the serving node knows which addresses it may dial. A key endpoint it
/// may not dial costs that issuer its keys, not the node its slice.
#[test]
fn a_key_endpoint_the_node_may_not_dial_leaves_its_issuer_without_keys() {
    let _env = EnvGuard::new(&[]);
    let _published = PublishedGatewayState;
    publish_gateway_egress_policy(
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "203.0.113.77/32", false)
            .expect("egress policy"),
    );

    let (translation, skipped) = translate(&[object(
        SECURITY,
        "RequestAuthentication",
        "apps",
        "two-issuers",
        json!({"jwtRules": [
            {
                "issuer": "https://denied.example.com",
                "jwksUri": "https://203.0.113.77/keys"
            },
            {
                "issuer": "https://allowed.example.com",
                "jwksUri": "https://allowed.example.com/keys"
            }
        ]}),
    )]);
    assert!(skipped.is_empty(), "{skipped:?}");

    let prepared = prepare(&translation.config, &runtime(MeshTopology::Sidecar, "apps"));
    let jwks = prepared
        .plugin_configs
        .iter()
        .find(|plugin| plugin.plugin_name == "jwks_auth")
        .expect("the RequestAuthentication is enforced");
    let provider = |issuer: &str| {
        jwks.config["providers"]
            .as_array()
            .expect("providers")
            .iter()
            .find(|provider| provider["issuer"] == issuer)
            .unwrap_or_else(|| panic!("{issuer} stays declared"))
    };
    let denied = provider("https://denied.example.com");
    assert!(denied.get("jwks_uri").is_none(), "{denied}");
    assert_eq!(denied["jwks"], r#"{"keys":[]}"#);
    let allowed = provider("https://allowed.example.com");
    assert_eq!(allowed["jwks_uri"], "https://allowed.example.com/keys");
}
