//! One translation pass collects every object that has to be refused.
//!
//! The controller translates the snapshot again without the objects a pass
//! refused, so a pass that ended at the first refusal would cost one full
//! translation per refused object. These tests pin the number of passes for
//! every kind of refusal, and that the outcome is still the one that refusing a
//! single object per pass reaches.

use std::collections::{BTreeSet, HashMap};

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslation,
    translate_k8s_objects_collecting_skips_with_pass_count,
};
use serde_json::{Value, json};

use super::k8s_route_admission_size_limits_tests::{
    assert_batched_matches_one_at_a_time, assert_data_plane_valid, gateway_class,
    http_route_to_gateway, multi_ns_options, object, pod_object, service_endpoint_slice,
    service_object, shared_gateway, single_header_http_route_rules, virtual_service,
};

const CREATED: &str = "2026-01-01T00:00:00Z";

/// The pass that refuses the objects and the one that translates the rest.
const ONE_REFUSING_PASS: usize = 2;

/// More passes than any snapshot may take, whatever it makes the translation
/// refuse. The largest legitimate number is six.
const PASS_BOUND: usize = 8;

fn translate(
    objects: &[K8sObject],
    pod_discovery: bool,
) -> (
    K8sTranslation,
    HashMap<K8sResourceKey, K8sTranslateError>,
    usize,
) {
    translate_k8s_objects_collecting_skips_with_pass_count(objects, multi_ns_options(pod_discovery))
        .expect("the snapshot must translate without the refused objects")
}

fn refused_names(skipped: &HashMap<K8sResourceKey, K8sTranslateError>) -> BTreeSet<String> {
    skipped
        .keys()
        .map(|key| format!("{}/{}", key.kind, key.name))
        .collect()
}

fn names<'a>(names: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    names.into_iter().map(ToOwned::to_owned).collect()
}

fn workload_entry(name: &str, address: &str, weight: u32) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "WorkloadEntry",
        "team-a",
        name,
        CREATED,
        json!({ "address": address, "weight": weight }),
    )
}

/// A `team-a` VirtualService on `<host>.example.com` with one route per entry of
/// `rules`, each matching the listed path prefixes.
fn path_virtual_service(name: &str, host: &str, rules: &[&[&str]]) -> K8sObject {
    let http: Vec<Value> = rules
        .iter()
        .map(|prefixes| {
            let matches: Vec<Value> = prefixes
                .iter()
                .map(|prefix| json!({ "uri": { "prefix": prefix } }))
                .collect();
            json!({
                "match": matches,
                "route": [{ "destination": { "host": "svc-a", "port": { "number": 8080 } } }]
            })
        })
        .collect();
    virtual_service(
        "team-a",
        name,
        CREATED,
        json!({ "hosts": [format!("{host}.example.com")], "http": http }),
    )
}

/// A `team-a` route without `parentRefs`, which shares the route table of the
/// namespace with its VirtualServices.
fn parentless_http_route(name: &str, created: &str, host: &str, header: &str) -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        name,
        created,
        json!({
            "hostnames": [host],
            "rules": single_header_http_route_rules("svc-a", header, "1")
        }),
    )
}

fn route_proxies<'a>(config: &'a GatewayConfig, host: &str) -> Vec<&'a str> {
    config
        .proxies
        .iter()
        .filter(|proxy| proxy.hosts.iter().any(|candidate| candidate == host))
        .map(|proxy| proxy.id.as_str())
        .collect()
}

#[test]
fn many_refused_istio_objects_take_one_pass() {
    let refused = 100usize;
    let mut objects = vec![
        workload_entry("healthy", "10.0.1.1", 1),
        path_virtual_service("healthy", "healthy", &[&["/"]]),
    ];
    for index in 0..refused {
        objects.push(workload_entry(
            &format!("invalid-{index:03}"),
            &format!("10.0.2.{index}"),
            100_000,
        ));
    }

    let (translation, skipped, passes) = translate(&objects, false);

    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(skipped.len(), refused);
    for (key, error) in &skipped {
        assert!(key.name.starts_with("invalid-"), "{key:?}");
        let message = error.to_string();
        assert!(
            message.contains("WorkloadEntry.weight") && message.contains(&key.name),
            "every refusal must carry its own reason: {message}"
        );
    }
    let mesh = translation.config.mesh.as_deref().expect("mesh config");
    assert_eq!(mesh.workloads.len(), 1);
    assert_eq!(
        route_proxies(&translation.config, "healthy.example.com").len(),
        1
    );
}

/// The refusals come from the phase that indexes references (ReferenceGrant,
/// Service) and from the one that translates (Istio kinds, routes).
#[test]
fn refusals_of_every_kind_share_one_pass() {
    let mut bad_service = service_object("team-b", "bad-service", Some("10.96.9.9"), true, 8080);
    bad_service.spec["ports"][0]["port"] = json!(70_000);
    let istio = |group: &str, kind: &str, name: &str, spec: Value| {
        object(&format!("{group}/v1"), kind, "team-a", name, CREATED, spec)
    };
    let objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        bad_service,
        object(
            "gateway.networking.k8s.io/v1beta1",
            "ReferenceGrant",
            "team-b",
            "bad-grant",
            CREATED,
            json!({
                "from": [{ "group": "gateway.networking.k8s.io", "kind": "HTTPRoute" }],
                "to": [{ "group": "", "kind": "Service" }]
            }),
        ),
        istio("networking.istio.io", "EnvoyFilter", "filter", json!({})),
        istio(
            "networking.istio.io",
            "DestinationRule",
            "no-host",
            json!({}),
        ),
        istio("networking.istio.io", "ServiceEntry", "no-hosts", json!({})),
        istio(
            "security.istio.io",
            "AuthorizationPolicy",
            "bad-action",
            json!({ "action": "BOGUS", "rules": [{}] }),
        ),
        istio(
            "security.istio.io",
            "PeerAuthentication",
            "bad-mode",
            json!({ "mtls": { "mode": "BOGUS" } }),
        ),
        workload_entry("bad-weight", "10.0.1.1", 100_000),
        path_virtual_service("healthy", "vs", &[&["/"]]),
        http_route_to_gateway(
            "team-a",
            "bad-route",
            CREATED,
            "infra",
            "shared-gw",
            &["bad.example.com"],
            json!([{ "notARuleField": true }]),
        ),
        http_route_to_gateway(
            "team-a",
            "healthy-route",
            CREATED,
            "infra",
            "shared-gw",
            &["route.example.com"],
            single_header_http_route_rules("svc-a", "x-healthy", "1"),
        ),
    ];

    let (_, refused, passes) = assert_batched_matches_one_at_a_time(&objects);
    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(refused.len(), 9, "{refused:?}");

    let (translation, skipped, _) = translate(&objects, false);
    assert_eq!(
        refused_names(&skipped),
        names([
            "AuthorizationPolicy/bad-action",
            "DestinationRule/no-host",
            "EnvoyFilter/filter",
            "HTTPRoute/bad-route",
            "PeerAuthentication/bad-mode",
            "ReferenceGrant/bad-grant",
            "Service/bad-service",
            "ServiceEntry/no-hosts",
            "WorkloadEntry/bad-weight",
        ])
    );
    for host in ["vs.example.com", "route.example.com"] {
        assert_eq!(route_proxies(&translation.config, host).len(), 1, "{host}");
    }
    // A refused security object keeps its fail-closed stand-in.
    let mesh = translation.config.mesh.as_deref().expect("mesh config");
    assert!(
        mesh.mesh_policies
            .iter()
            .any(|policy| policy.name == "bad-action")
    );
    assert!(
        mesh.peer_authentications
            .iter()
            .any(|policy| policy.name == "bad-mode")
    );
}

/// Two API versions of one object are two objects, and only the one that fails
/// is left out.
#[test]
fn only_the_refused_api_version_is_left_out() {
    let mut invalid = workload_entry("vm", "10.0.1.2", 100_000);
    invalid.api_version = "networking.istio.io/v1beta1".to_string();
    let objects = [workload_entry("vm", "10.0.1.1", 1), invalid];

    let (translation, skipped, passes) = translate(&objects, false);

    assert_eq!(passes, ONE_REFUSING_PASS);
    let versions: Vec<&str> = skipped.keys().map(|key| key.api_version.as_str()).collect();
    assert_eq!(versions, ["networking.istio.io/v1beta1"]);
    let mesh = translation.config.mesh.as_deref().expect("mesh config");
    assert_eq!(mesh.workloads.len(), 1);
}

/// `my.app` derives the proxy ids `istio-vs-team-a-my-app-0`, `-1-0` and `-1-1`.
/// The second one already belongs to `my-app-1`, so `my.app` is refused, and the
/// first one it derived must be free for `my-app` in the same pass.
#[test]
fn a_refused_virtual_service_keeps_no_route_id() {
    let objects = [
        path_virtual_service("my-app-1", "one", &[&["/"]]),
        path_virtual_service("my.app", "two", &[&["/a"], &["/b", "/c"]]),
        path_virtual_service("my-app", "three", &[&["/"]]),
    ];

    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);

    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(refused, names(["my.app"]));
    for host in ["one.example.com", "three.example.com"] {
        assert_eq!(route_proxies(&translation.config, host).len(), 1, "{host}");
    }
    assert!(route_proxies(&translation.config, "two.example.com").is_empty());
}

/// Pod identities are judged last, once the rest of the snapshot is settled.
#[test]
fn many_pods_without_a_valid_identity_are_refused_in_one_pass() {
    let refused = 40usize;
    let mut backends = Vec::new();
    let mut objects = Vec::new();
    for index in 0..refused {
        let ip = format!("10.1.0.{}", index + 1);
        let mut pod = pod_object("team-a", &format!("invalid-{index:02}"), &ip);
        pod.spec = json!({ "serviceAccountName": "not an account" });
        objects.push(pod);
        // Every other Pod backs both Services, the rest none.
        if index % 2 == 0 {
            backends.push(ip);
        }
    }
    let mut healthy = pod_object("team-a", "healthy", "10.1.1.1");
    healthy.spec = json!({ "serviceAccountName": "reviews" });
    objects.push(healthy);
    backends.push("10.1.1.1".to_string());
    for (service, ip) in [("reviews", "10.96.1.1"), ("reviews-admin", "10.96.1.2")] {
        objects.push(service_object("team-a", service, Some(ip), true, 8080));
        objects.push(service_endpoint_slice(
            "team-a",
            &format!("{service}-1"),
            service,
            8080,
            &backends,
        ));
    }

    let (translation, skipped, passes) = translate(&objects, true);

    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(skipped.len(), refused);
    assert!(
        skipped
            .iter()
            .all(|(key, error)| key.kind == "Pod" && error.to_string().contains("SPIFFE")),
        "{skipped:?}"
    );
    let mesh = translation.config.mesh.as_deref().expect("mesh config");
    assert_eq!(mesh.workloads.len(), 2, "{:?}", mesh.workloads);
    assert!(
        mesh.workloads
            .iter()
            .all(|workload| workload.service_account.as_deref() == Some("reviews"))
    );
}

/// The routes merge into one proxy, which carries the id of only one of them.
/// It has to go for all of them at once, not pass from one to the next.
#[test]
fn every_route_of_a_merged_proxy_that_loses_to_an_older_route_is_refused_in_one_pass() {
    let merged = 20usize;
    let mut objects = vec![
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        path_virtual_service("older", "app", &[&["/"]]),
        parentless_http_route("other", CREATED, "other.example.com", "x-other"),
    ];
    for index in 0..merged {
        objects.push(parentless_http_route(
            &format!("merged-{index:02}"),
            &format!("2026-01-02T00:{index:02}:00Z"),
            "app.example.com",
            &format!("x-{index:02}"),
        ));
    }

    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);

    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(refused.len(), merged, "{refused:?}");
    assert!(refused.iter().all(|name| name.starts_with("merged-")));
    assert_eq!(
        route_proxies(&translation.config, "app.example.com"),
        ["istio-vs-team-a-older-0"]
    );
    assert_eq!(
        route_proxies(&translation.config, "other.example.com").len(),
        1
    );
}

/// The proxy carries the id of the newer route, but it also serves a route that
/// is older than the VirtualService, and that one keeps its place.
#[test]
fn a_merged_proxy_keeps_the_place_of_its_oldest_route() {
    let mut virtual_service = path_virtual_service("between", "app", &[&["/"]]);
    virtual_service.metadata.creation_timestamp = Some("2026-01-02T00:00:00Z".to_string());
    let objects = [
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        parentless_http_route(
            "newest",
            "2026-01-03T00:00:00Z",
            "app.example.com",
            "x-newest",
        ),
        parentless_http_route("oldest", CREATED, "app.example.com", "x-oldest"),
        virtual_service,
    ];

    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);

    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(refused, names(["between"]));
    assert_eq!(
        route_proxies(&translation.config, "app.example.com").len(),
        1
    );
}

/// A host name with a label of 64 characters, which no data plane accepts.
fn invalid_host() -> String {
    format!("{}.example.com", "a".repeat(64))
}

#[test]
fn every_merged_route_with_an_invalid_host_is_refused_in_one_pass() {
    let invalid_host = invalid_host();
    let invalid = 20usize;
    let mut objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
    ];
    for index in 0..invalid {
        objects.push(http_route_to_gateway(
            "team-a",
            &format!("invalid-{index:02}"),
            &format!("2026-01-01T00:{index:02}:00Z"),
            "infra",
            "shared-gw",
            &["app.example.com", &invalid_host],
            single_header_http_route_rules("svc-a", &format!("x-{index:02}"), "1"),
        ));
    }
    objects.push(http_route_to_gateway(
        "team-a",
        "healthy",
        "2026-01-02T00:00:00Z",
        "infra",
        "shared-gw",
        &["app.example.com"],
        single_header_http_route_rules("svc-a", "x-healthy", "1"),
    ));

    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);

    assert_eq!(passes, ONE_REFUSING_PASS);
    assert_eq!(refused.len(), invalid, "{refused:?}");
    assert!(!refused.contains("healthy"));
    assert_eq!(
        route_proxies(&translation.config, "app.example.com").len(),
        1
    );
}

/// Every route has the same match, so each one keeps the next off the listener
/// until it is refused itself. The number of passes must not follow the length
/// of that chain although the refusals have nothing to do with a size limit.
#[test]
fn a_chain_of_refused_claims_takes_a_bounded_number_of_passes() {
    let invalid_host = invalid_host();
    let mut pass_counts = BTreeSet::new();
    for length in [12usize, 40] {
        let mut objects = vec![
            gateway_class(),
            shared_gateway("infra", "shared-gw", None),
            service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
            http_route_to_gateway(
                "team-a",
                "healthy",
                CREATED,
                "infra",
                "shared-gw",
                &["app.example.com"],
                single_header_http_route_rules("svc-a", "x-healthy", "1"),
            ),
        ];
        for index in 0..length {
            objects.push(http_route_to_gateway(
                "team-a",
                &format!("link-{index:02}"),
                &format!("2026-01-02T00:{index:02}:00Z"),
                "infra",
                "shared-gw",
                &[&invalid_host],
                single_header_http_route_rules("svc-a", "x-same", "1"),
            ));
        }

        let (translation, skipped, passes) = translate(&objects, false);

        assert!(passes <= PASS_BOUND, "length {length}: {passes} passes");
        pass_counts.insert(passes);
        assert_data_plane_valid(&translation.config);
        assert_eq!(
            route_proxies(&translation.config, "app.example.com").len(),
            1
        );
        // The oldest links are refused, one per pass; the rest is withdrawn.
        let expected: BTreeSet<String> = (0..passes - 1)
            .map(|index| format!("HTTPRoute/link-{index:02}"))
            .collect();
        assert_eq!(refused_names(&skipped), expected, "length {length}");
        assert!(route_proxies(&translation.config, &invalid_host).is_empty());
        assert!(
            translation
                .warnings
                .iter()
                .any(|warning| warning.contains("stay withdrawn until")),
            "{:?}",
            translation.warnings
        );
    }
    assert_eq!(pass_counts.len(), 1, "{pass_counts:?}");
}
