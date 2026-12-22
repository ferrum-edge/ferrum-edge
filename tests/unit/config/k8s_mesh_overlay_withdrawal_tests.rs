//! Kubernetes mesh-overlay withdrawal (issue #2452).
//!
//! Deleting the last mesh-contributing Kubernetes object used to leave the
//! previously published mesh live forever: the translator represented a
//! managed-but-empty mesh as `GatewayConfig.mesh == None`, and the reconciler
//! read that same `None` as "Kubernetes has no mesh update, keep the active
//! mesh". `GatewayConfig.k8s_mesh_overlay` now separates the two states:
//!
//! * `NoAuthority` — this source is not a mesh owner; leave other sources'
//!   mesh state alone.
//! * `Authoritative` — the published mesh is a retained non-Kubernetes
//!   `base_mesh` plus a Kubernetes overlay layered on top, and an EMPTY overlay
//!   is a withdrawal.
//!
//! Ownership is keyed by OBJECT IDENTITY (collection + namespace + the
//! resource's own key), never by namespace: a namespace routinely holds
//! objects from several sources at once, so withdrawing a namespace would
//! erase mesh state Kubernetes never published.
//!
//! These tests cover both states end to end: real translations for Service /
//! Workload, AuthorizationPolicy / PeerAuthentication / RequestAuthentication,
//! ServiceEntry / WorkloadEntry, same-namespace mixed-source ownership,
//! same-name collisions, mesh-global blocks, drift (re-publication without
//! duplication), watch-scope shrink, CP full-reload composition, publication
//! atomicity, and repeated-empty idempotence.

use std::collections::{BTreeSet, HashMap};

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    compose_db_with_k8s_overlay, empty_k8s_overlay_slot, merge_k8s_translation,
    store_accepted_k8s_overlay, swap_merged_k8s_translation,
};
use ferrum_edge::config::types::{GatewayConfig, K8sMeshOverlay, Upstream};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
    translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    MeshConfig, MeshCorsOriginMatch, MeshCorsPolicy, MeshDestinationRule, MeshExtAuthzProvider,
    MeshPolicy, MeshProxyConfig, MeshRequestAuthentication, MeshService, MeshSidecar,
    MeshTelemetryConfig, MeshTelemetryResource, MeshVirtualServiceCorsPolicy,
    MeshVirtualServiceHttpRoutes, MeshWaypointBinding, MtlsMode, OutboundTrafficPolicy,
    PeerAuthentication, PolicyScope, ServiceEntry, Workload, WorkloadSelector,
};
use serde_json::{Value, json};

// ── Fixtures ──────────────────────────────────────────────────────────────

/// Translation options for a controller that DOES watch mesh-contributing
/// kinds, i.e. an authoritative mesh owner.
fn authoritative_options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(Vec::new())
    .with_pod_discovery_enabled(true)
    .with_mesh_overlay_authority(true)
}

/// Translation options for a controller that watches no mesh-contributing
/// kind and therefore owns nothing.
fn non_authoritative_options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(Vec::new())
    .with_mesh_overlay_authority(false)
}

fn object(api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
            generation: None,
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn service() -> K8sObject {
    object(
        "v1",
        "Service",
        "default",
        "reviews",
        json!({
            "ports": [{
                "name": "http",
                "port": 9080,
                "targetPort": 9080,
                "appProtocol": "http"
            }]
        }),
    )
}

fn ready_pod() -> K8sObject {
    let mut pod = object(
        "v1",
        "Pod",
        "default",
        "reviews-v1",
        json!({
            "serviceAccountName": "reviews",
            "nodeName": "node-a",
            "containers": [{
                "ports": [{"name": "http", "containerPort": 9080, "protocol": "TCP"}]
            }]
        }),
    );
    pod.metadata
        .labels
        .insert("app".to_string(), "reviews".to_string());
    pod.status = json!({
        "phase": "Running",
        "podIP": "10.1.0.10",
        "conditions": [{"type": "Ready", "status": "True"}]
    });
    pod
}

fn endpoint_slice() -> K8sObject {
    let mut slice = object(
        "discovery.k8s.io/v1",
        "EndpointSlice",
        "default",
        "reviews-abc",
        json!({
            "addressType": "IPv4",
            "endpoints": [{
                "addresses": ["10.1.0.10"],
                "targetRef": {"kind": "Pod", "name": "reviews-v1", "namespace": "default"},
                "conditions": {"ready": true}
            }],
            "ports": [{"name": "http", "port": 9080}]
        }),
    );
    slice.metadata.labels.insert(
        "kubernetes.io/service-name".to_string(),
        "reviews".to_string(),
    );
    slice
}

fn authorization_policy(namespace: &str) -> K8sObject {
    authorization_policy_with_not_ports(namespace, &[])
}

fn authorization_policy_with_not_ports(namespace: &str, not_ports: &[&str]) -> K8sObject {
    let mut operation = serde_json::Map::new();
    operation.insert("ports".to_string(), json!(["9080"]));
    if !not_ports.is_empty() {
        operation.insert(
            "notPorts".to_string(),
            json!(
                not_ports
                    .iter()
                    .map(|pattern| pattern.to_string())
                    .collect::<Vec<_>>()
            ),
        );
    }
    object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        namespace,
        "allow-reviews",
        json!({
            "action": "ALLOW",
            "rules": [{"to": [{"operation": operation}]}]
        }),
    )
}

fn peer_authentication(namespace: &str) -> K8sObject {
    object(
        "security.istio.io/v1",
        "PeerAuthentication",
        namespace,
        "strict-mtls",
        json!({"mtls": {"mode": "STRICT"}}),
    )
}

fn request_authentication(namespace: &str) -> K8sObject {
    object(
        "security.istio.io/v1",
        "RequestAuthentication",
        namespace,
        "jwt",
        json!({
            "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/certs"
            }]
        }),
    )
}

fn service_entry(namespace: &str, name: &str, host: &str) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "ServiceEntry",
        namespace,
        name,
        json!({
            "hosts": [host],
            "resolution": "DNS",
            "ports": [{"number": 443, "name": "https", "protocol": "TLS"}]
        }),
    )
}

fn workload_entry(namespace: &str) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "WorkloadEntry",
        namespace,
        "vm-api",
        json!({
            "address": "vm-api.example",
            "serviceAccount": "api",
            "service": "api",
            "labels": {"app": "api"},
            "ports": {"http": 8080}
        }),
    )
}

/// Translate an authoritative Kubernetes snapshot into a `GatewayConfig`.
fn authoritative_translation(objects: &[K8sObject]) -> GatewayConfig {
    translate_k8s_objects(objects, authoritative_options())
        .expect("translation succeeds")
        .config
}

/// The authoritative EMPTY snapshot: every mesh-contributing object deleted.
fn authoritative_empty_translation() -> GatewayConfig {
    authoritative_translation(&[])
}

/// A hand-built authoritative Kubernetes overlay, for coverage a real
/// translation cannot reach conveniently (every mesh collection at once).
fn authoritative_overlay(mesh: Option<MeshConfig>) -> GatewayConfig {
    GatewayConfig {
        mesh: mesh.map(Box::new),
        http_tls_listen_ports: Default::default(),
        stream_tls_alpn_disabled_ports: Default::default(),
        k8s_mesh_overlay: K8sMeshOverlay::authoritative_translation(),
        ..GatewayConfig::default()
    }
}

/// An active snapshot whose mesh is owned entirely by a non-Kubernetes source
/// (native / file / xDS).
fn other_source_config(mesh: MeshConfig) -> GatewayConfig {
    GatewayConfig {
        mesh: Some(Box::new(mesh)),
        ..GatewayConfig::default()
    }
}

fn managed(namespaces: &[&str]) -> BTreeSet<String> {
    namespaces.iter().map(|ns| ns.to_string()).collect()
}

fn native_mesh_service(namespace: &str, name: &str) -> MeshService {
    MeshService {
        cluster_ips: vec!["10.96.0.7".to_string()],
        name: name.to_string(),
        namespace: namespace.to_string(),
        ports: Vec::new(),
        workloads: Vec::new(),
        protocol_overrides: HashMap::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

fn mesh_of(config: &GatewayConfig) -> &MeshConfig {
    config.mesh.as_deref().expect("mesh must be published")
}

fn service_names(mesh: &MeshConfig, namespace: &str) -> Vec<String> {
    mesh.services
        .iter()
        .filter(|svc| svc.namespace == namespace)
        .map(|svc| svc.name.clone())
        .collect()
}

// ── Translator: authority marking ─────────────────────────────────────────

#[test]
fn authoritative_translator_marks_an_empty_snapshot_as_authoritative() {
    let empty = authoritative_empty_translation();

    assert!(
        empty.mesh.is_none(),
        "an empty mesh must still serialize as `mesh: None`"
    );
    assert_eq!(
        empty.k8s_mesh_overlay,
        K8sMeshOverlay::Authoritative { base_mesh: None },
        "an empty managed snapshot is an authoritative withdrawal, not a missing update"
    );
}

#[test]
fn a_translation_owns_its_whole_mesh_and_nothing_underneath_it() {
    let translation = authoritative_translation(&[
        service_entry("alpha", "api", "api.example.com"),
        service_entry("beta", "cdn", "cdn.example.com"),
    ]);

    assert_eq!(
        translation.k8s_mesh_overlay,
        K8sMeshOverlay::Authoritative { base_mesh: None },
        "a raw translation has no base layer: its whole mesh is Kubernetes-owned"
    );
    assert_eq!(mesh_of(&translation).service_entries.len(), 2);
}

#[test]
fn non_authoritative_translator_never_claims_mesh_ownership() {
    let translation = translate_k8s_objects(&[], non_authoritative_options())
        .expect("translation succeeds")
        .config;

    assert_eq!(translation.k8s_mesh_overlay, K8sMeshOverlay::NoAuthority);
    assert!(!translation.k8s_mesh_overlay.is_authoritative());
}

// ── Withdrawal by resource kind ───────────────────────────────────────────

#[test]
fn deleting_the_last_service_and_workload_withdraws_the_mesh_overlay() {
    let populated = authoritative_translation(&[service(), ready_pod(), endpoint_slice()]);
    let mesh = mesh_of(&populated);
    assert_eq!(mesh.services.len(), 1);
    assert_eq!(mesh.workloads.len(), 1);

    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    let active = merge_k8s_translation(&GatewayConfig::default(), &populated, &managed);
    assert!(active.mesh.is_some(), "the K8s mesh must publish first");

    let withdrawn = merge_k8s_translation(&active, &empty, &managed);

    assert!(
        withdrawn.mesh.is_none(),
        "deleting the last Service/Pod/EndpointSlice must withdraw the mesh overlay"
    );
}

#[test]
fn deleting_the_last_policies_withdraws_the_mesh_overlay() {
    let populated = authoritative_translation(&[
        authorization_policy("default"),
        peer_authentication("default"),
        request_authentication("default"),
    ]);
    let mesh = mesh_of(&populated);
    assert_eq!(mesh.mesh_policies.len(), 1);
    assert_eq!(mesh.peer_authentications.len(), 1);
    assert_eq!(mesh.request_authentications.len(), 1);

    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    let active = merge_k8s_translation(&GatewayConfig::default(), &populated, &managed);
    assert!(active.mesh.is_some());

    let withdrawn = merge_k8s_translation(&active, &empty, &managed);

    assert!(
        withdrawn.mesh.is_none(),
        "a deleted AuthorizationPolicy / PeerAuthentication / RequestAuthentication must not \
         keep governing traffic"
    );
}

#[test]
fn authorization_policy_wildcard_not_ports_update_and_withdrawal() {
    // Issue #3237 acceptance: wildcard notPorts must survive apply → update →
    // delete/withdrawal through the Kubernetes overlay path, not just first
    // construction.
    let managed = managed(&["default"]);
    let initial =
        authoritative_translation(&[authorization_policy_with_not_ports("default", &["8*"])]);
    let active = merge_k8s_translation(&GatewayConfig::default(), &initial, &managed);
    {
        let initial_request = &mesh_of(&active).mesh_policies[0].rules[0].to[0];
        assert_eq!(initial_request.ports, vec![9080]);
        assert!(initial_request.not_ports.is_empty());
        assert_eq!(
            initial_request.not_port_patterns,
            vec!["8*".to_string()],
            "first apply must project wildcard notPorts into not_port_patterns"
        );
    }

    let updated =
        authoritative_translation(&[authorization_policy_with_not_ports("default", &["*443"])]);
    let after_update = merge_k8s_translation(&active, &updated, &managed);
    {
        let updated_request = &mesh_of(&after_update).mesh_policies[0].rules[0].to[0];
        assert_eq!(updated_request.ports, vec![9080]);
        assert!(updated_request.not_ports.is_empty());
        assert_eq!(
            updated_request.not_port_patterns,
            vec!["*443".to_string()],
            "update must replace the modeled not_port_patterns generation"
        );
        assert_ne!(
            updated_request.not_port_patterns,
            vec!["8*".to_string()],
            "update must change wildcard notPorts behavior, not leave the prior generation"
        );
    }

    let withdrawn =
        merge_k8s_translation(&after_update, &authoritative_empty_translation(), &managed);
    assert!(
        withdrawn.mesh.is_none(),
        "deleting the AuthorizationPolicy must withdraw the modeled wildcard notPorts policy"
    );
}

#[test]
fn deleting_the_last_service_entry_and_workload_entry_withdraws_the_mesh_overlay() {
    let populated = authoritative_translation(&[
        service_entry("default", "api", "api.example.com"),
        workload_entry("default"),
    ]);
    let mesh = mesh_of(&populated);
    assert_eq!(mesh.service_entries.len(), 1);
    assert_eq!(mesh.workloads.len(), 1);

    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    let active = merge_k8s_translation(&GatewayConfig::default(), &populated, &managed);
    assert!(active.mesh.is_some());

    let withdrawn = merge_k8s_translation(&active, &empty, &managed);

    assert!(
        withdrawn.mesh.is_none(),
        "a deleted ServiceEntry / WorkloadEntry must stop being routable"
    );
}

// ── Ownership boundaries ──────────────────────────────────────────────────

#[test]
fn withdrawal_preserves_mesh_state_owned_by_another_source() {
    // A native/file/xDS source owns `native/native-svc`; Kubernetes owns
    // `default/*`. Kubernetes withdrawing everything it owns must not touch
    // the other source's object.
    let mut active = other_source_config(MeshConfig {
        services: vec![native_mesh_service("native", "native-svc")],
        ..MeshConfig::default()
    });
    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    active = merge_k8s_translation(
        &active,
        &authoritative_translation(&[service_entry("default", "api", "api.example.com")]),
        &managed,
    );
    let active_mesh = mesh_of(&active);
    assert_eq!(active_mesh.services.len(), 1);
    assert_eq!(active_mesh.service_entries.len(), 1);

    let withdrawn = merge_k8s_translation(&active, &empty, &managed);

    let mesh = withdrawn
        .mesh
        .as_deref()
        .expect("mesh owned by another source must survive a Kubernetes withdrawal");
    assert!(
        mesh.service_entries.is_empty(),
        "the Kubernetes-owned ServiceEntry must be withdrawn"
    );
    assert_eq!(
        mesh.services.len(),
        1,
        "the natively owned service must survive"
    );
    assert_eq!(mesh.services[0].namespace, "native");
}

#[test]
fn withdrawal_preserves_another_sources_mesh_state_in_the_same_namespace() {
    // The root-review case: the other source's object lives in the SAME
    // namespace Kubernetes owns objects in, and is of the same kind as one of
    // them. Namespace-scoped withdrawal would delete it; identity-scoped
    // withdrawal must not.
    let base = other_source_config(MeshConfig {
        services: vec![native_mesh_service("default", "native-svc")],
        ..MeshConfig::default()
    });
    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    let objects = [
        service(),
        ready_pod(),
        endpoint_slice(),
        service_entry("default", "api", "api.example.com"),
    ];
    let overlay = authoritative_translation(&objects);

    let published = merge_k8s_translation(&base, &overlay, &managed);

    let published_mesh = mesh_of(&published);
    assert_eq!(
        service_names(published_mesh, "default"),
        vec!["native-svc".to_string(), "reviews".to_string()],
        "a non-empty Kubernetes publish must add to, not replace, a shared namespace"
    );
    assert_eq!(published_mesh.service_entries.len(), 1);
    assert_eq!(published_mesh.workloads.len(), 1);

    let withdrawn = merge_k8s_translation(&published, &empty, &managed);

    let mesh = withdrawn
        .mesh
        .as_deref()
        .expect("the other source's same-namespace mesh state must survive the withdrawal");
    assert_eq!(
        service_names(mesh, "default"),
        vec!["native-svc".to_string()],
        "only the Kubernetes-owned service may be withdrawn"
    );
    assert_eq!(mesh.services[0].cluster_ips, vec!["10.96.0.7".to_string()]);
    assert!(mesh.service_entries.is_empty());
    assert!(mesh.workloads.is_empty());
}

#[test]
fn a_same_name_collision_gives_kubernetes_precedence_then_restores_the_base() {
    // Both sources author `default/reviews`. Kubernetes must win
    // deterministically while its overlay is present — ONE object, the
    // Kubernetes one — and the base object must come back when it withdraws.
    // Neither "keep both" nor "lose both" is acceptable.
    let base_service = MeshService {
        cluster_ips: vec!["10.96.0.7".to_string()],
        name: "reviews".to_string(),
        namespace: "default".to_string(),
        ports: Vec::new(),
        workloads: Vec::new(),
        protocol_overrides: HashMap::new(),
        uid: None,
        allow_path_parameters: false,
    };
    let base = other_source_config(MeshConfig {
        services: vec![base_service.clone()],
        ..MeshConfig::default()
    });
    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    let overlay = authoritative_translation(&[service()]);

    let published = merge_k8s_translation(&base, &overlay, &managed);

    let published_mesh = mesh_of(&published);
    assert_eq!(
        published_mesh.services.len(),
        1,
        "a same-key collision must resolve, not leave two ambiguous duplicates"
    );
    let winner = &published_mesh.services[0];
    assert!(
        winner.cluster_ips.is_empty() && !winner.ports.is_empty(),
        "Kubernetes must win the collision while its overlay is present, got {winner:?}"
    );

    let withdrawn = merge_k8s_translation(&published, &empty, &managed);

    let mesh = withdrawn
        .mesh
        .as_deref()
        .expect("the shadowed base object must be restored, not withdrawn with the overlay");
    assert_eq!(mesh.services, vec![base_service]);
}

#[test]
fn a_source_without_mesh_authority_never_withdraws_another_sources_mesh() {
    let active = other_source_config(MeshConfig {
        services: vec![native_mesh_service("default", "native-svc")],
        ..MeshConfig::default()
    });
    let no_authority = translate_k8s_objects(&[], non_authoritative_options())
        .expect("translation succeeds")
        .config;

    let merged = merge_k8s_translation(&active, &no_authority, &managed(&["default"]));

    let mesh = mesh_of(&merged);
    assert_eq!(
        mesh.services.len(),
        1,
        "a controller that watches no mesh kind owns nothing and may withdraw nothing"
    );
}

#[test]
fn mesh_global_blocks_owned_by_another_source_survive_the_overlay_lifecycle() {
    let base = other_source_config(MeshConfig {
        outbound_traffic_policy: Some(OutboundTrafficPolicy::RegistryOnly),
        ..MeshConfig::default()
    });
    let managed = managed(&["default"]);
    let empty = authoritative_empty_translation();
    let overlay = authoritative_translation(&[service_entry("default", "api", "api.example.com")]);

    let published = merge_k8s_translation(&base, &overlay, &managed);

    assert_eq!(
        mesh_of(&published).outbound_traffic_policy,
        Some(OutboundTrafficPolicy::RegistryOnly),
        "Kubernetes does not translate mesh-global blocks, so it must not own them"
    );

    let withdrawn = merge_k8s_translation(&published, &empty, &managed);

    assert_eq!(
        mesh_of(&withdrawn).outbound_traffic_policy,
        Some(OutboundTrafficPolicy::RegistryOnly),
        "a Kubernetes withdrawal must not clear another source's mesh-global policy"
    );
    assert!(mesh_of(&withdrawn).service_entries.is_empty());
}

/// The root-namespace `istio` ConfigMap carrying `meshConfig` (issue #7808).
fn istio_mesh_config_map(mesh: &str) -> K8sObject {
    object(
        "v1",
        "ConfigMap",
        "istio-system",
        "istio",
        json!({ "data": { "mesh": mesh } }),
    )
}

fn translated_outbound_policy(mesh: &str) -> (Option<OutboundTrafficPolicy>, Vec<String>) {
    let translation =
        translate_k8s_objects(&[istio_mesh_config_map(mesh)], authoritative_options())
            .expect("translation succeeds");
    let policy = translation
        .config
        .mesh
        .as_deref()
        .and_then(|mesh| mesh.outbound_traffic_policy);
    (policy, translation.warnings)
}

#[test]
fn mesh_config_outbound_traffic_policy_is_translated_from_the_istio_config_map() {
    let (policy, warnings) =
        translated_outbound_policy("outboundTrafficPolicy: {mode: REGISTRY_ONLY}");
    assert_eq!(policy, Some(OutboundTrafficPolicy::RegistryOnly));
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

    let (policy, warnings) =
        translated_outbound_policy("outboundTrafficPolicy:\n  mode: ALLOW_ANY\n");
    assert_eq!(policy, Some(OutboundTrafficPolicy::AllowAny));
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

    // A policy supplied through a top-level YAML merge key is still read: the
    // decoder keeps `<<` as a literal key rather than applying the merge.
    for mesh in [
        "<<: {outboundTrafficPolicy: {mode: REGISTRY_ONLY}}",
        "defaults: &defaults {outboundTrafficPolicy: {mode: REGISTRY_ONLY}}\n<<: [*defaults]\n",
    ] {
        let (policy, warnings) = translated_outbound_policy(mesh);
        assert_eq!(policy, Some(OutboundTrafficPolicy::RegistryOnly), "{mesh}");
        assert!(
            warnings.is_empty(),
            "{mesh}: unexpected warnings: {warnings:?}"
        );
    }
    // An explicit key wins over a merged one.
    let (policy, _) = translated_outbound_policy(
        "<<: {outboundTrafficPolicy: {mode: REGISTRY_ONLY}}\noutboundTrafficPolicy: {mode: ALLOW_ANY}\n",
    );
    assert_eq!(policy, Some(OutboundTrafficPolicy::AllowAny));

    // No declared mode leaves the mesh-wide tier to other sources.
    for mesh in [
        "defaultProviders: {}",
        "outboundTrafficPolicy: {}",
        "outboundTrafficPolicy: {mode: null}",
        "outboundTrafficPolicy: null",
    ] {
        let (policy, warnings) = translated_outbound_policy(mesh);
        assert_eq!(policy, None, "{mesh}");
        assert!(
            warnings.is_empty(),
            "{mesh}: unexpected warnings: {warnings:?}"
        );
    }

    // Unrepresentable present blocks fail closed with a warning.
    for mesh in [
        "outboundTrafficPolicy: {mode: ALOW_ANY}",
        "outboundTrafficPolicy: {mode: 1}",
        "outboundTrafficPolicy: REGISTRY_ONLY",
        "outboundTrafficPolicy: {mode: ALLOW_ANY, egressProxy: {host: egress.example}}",
        "outboundTrafficPolicy: {mod: ALLOW_ANY}",
        "base: &base {mode: REGISTRY_ONLY}\noutboundTrafficPolicy: {<<: *base}\n",
    ] {
        let (policy, warnings) = translated_outbound_policy(mesh);
        assert_eq!(policy, Some(OutboundTrafficPolicy::RegistryOnly), "{mesh}");
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("meshConfig.outboundTrafficPolicy")),
            "{mesh}: expected a fail-closed warning, got {warnings:?}"
        );
    }
}

#[test]
fn a_refused_mesh_config_map_keeps_its_outbound_traffic_policy() {
    // An unrelated meshConfig error refuses the whole ConfigMap. Its
    // REGISTRY_ONLY must survive the skip instead of falling back to ALLOW_ANY.
    let objects = [istio_mesh_config_map(
        "defaultProviders: {tracing: zipkin}\noutboundTrafficPolicy: {mode: REGISTRY_ONLY}\n",
    )];
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, authoritative_options())
            .expect("translation completes with the ConfigMap skipped");
    assert!(
        skipped.keys().any(|key| key.kind == "ConfigMap"),
        "the malformed ConfigMap must be reported as skipped"
    );
    assert_eq!(
        translation
            .config
            .mesh
            .as_deref()
            .and_then(|mesh| mesh.outbound_traffic_policy),
        Some(OutboundTrafficPolicy::RegistryOnly)
    );

    // A refused ConfigMap's fail-closed policy still reports why.
    let (translation, _) = translate_k8s_objects_collecting_skips(
        &[istio_mesh_config_map(
            "defaultProviders: {tracing: zipkin}\noutboundTrafficPolicy: {mode: ALOW_ANY}\n",
        )],
        authoritative_options(),
    )
    .expect("translation completes");
    assert_eq!(
        translation
            .config
            .mesh
            .as_deref()
            .and_then(|mesh| mesh.outbound_traffic_policy),
        Some(OutboundTrafficPolicy::RegistryOnly)
    );
    assert!(
        translation
            .warnings
            .iter()
            .any(|warning| warning.contains("meshConfig.outboundTrafficPolicy")),
        "the fail-closed reason of a refused ConfigMap must be reported: {:?}",
        translation.warnings
    );

    // A refused ConfigMap that declares ALLOW_ANY keeps ALLOW_ANY, and one
    // that declares no policy carries nothing.
    for (mesh, expected) in [
        (
            "defaultProviders: {tracing: zipkin}\noutboundTrafficPolicy: {mode: ALLOW_ANY}\n",
            Some(OutboundTrafficPolicy::AllowAny),
        ),
        ("defaultProviders: {tracing: zipkin}\n", None),
    ] {
        let (translation, _) = translate_k8s_objects_collecting_skips(
            &[istio_mesh_config_map(mesh)],
            authoritative_options(),
        )
        .expect("translation completes");
        assert_eq!(
            translation
                .config
                .mesh
                .as_deref()
                .and_then(|mesh| mesh.outbound_traffic_policy),
            expected,
            "{mesh}"
        );
    }
}

#[test]
fn mesh_config_outbound_traffic_policy_is_ignored_when_mesh_config_is_not_a_source() {
    // A controller with FERRUM_K8S_WATCH_MESH_CONFIG=false can still see the
    // root ConfigMap through another ConfigMap watch; it must not apply.
    let options = authoritative_options().with_mesh_config_outbound_policy_enabled(false);
    for mesh in [
        "outboundTrafficPolicy: {mode: ALLOW_ANY}",
        "outboundTrafficPolicy: {mode: ALOW_ANY}",
        "defaultProviders: {tracing: zipkin}\noutboundTrafficPolicy: {mode: ALLOW_ANY}\n",
    ] {
        let (translation, _) =
            translate_k8s_objects_collecting_skips(&[istio_mesh_config_map(mesh)], options.clone())
                .expect("translation completes");
        assert!(
            !translation
                .warnings
                .iter()
                .any(|warning| warning.contains("outboundTrafficPolicy")),
            "{mesh}: an unconsumed policy must not be reported as enforced"
        );
        assert_eq!(
            translation
                .config
                .mesh
                .as_deref()
                .and_then(|mesh| mesh.outbound_traffic_policy),
            None,
            "{mesh}"
        );
    }
}

#[test]
fn mesh_config_outbound_traffic_policy_reaches_the_composed_mesh_and_is_withdrawn() {
    let managed = managed(&["default"]);
    let registry_only = authoritative_translation(&[istio_mesh_config_map(
        "outboundTrafficPolicy: {mode: REGISTRY_ONLY}",
    )]);

    // A CP with no other mesh source: the ConfigMap's mode is published.
    let published = merge_k8s_translation(&GatewayConfig::default(), &registry_only, &managed);
    assert_eq!(
        mesh_of(&published).outbound_traffic_policy,
        Some(OutboundTrafficPolicy::RegistryOnly),
        "meshConfig.outboundTrafficPolicy must reach the published mesh"
    );

    // Deleting the ConfigMap (or its mode) withdraws the Kubernetes value.
    let withdrawn = merge_k8s_translation(&published, &authoritative_empty_translation(), &managed);
    assert!(
        withdrawn
            .mesh
            .as_deref()
            .is_none_or(|mesh| mesh.outbound_traffic_policy.is_none()),
        "a withdrawn ConfigMap must not leave its policy behind"
    );

    // Layered on a base that sets the policy, the ConfigMap's explicit mode
    // wins while it is declared, and the base value comes back afterwards.
    let base = other_source_config(MeshConfig {
        outbound_traffic_policy: Some(OutboundTrafficPolicy::RegistryOnly),
        ..MeshConfig::default()
    });
    let allow_any = authoritative_translation(&[istio_mesh_config_map(
        "outboundTrafficPolicy: {mode: ALLOW_ANY}",
    )]);
    let overridden = merge_k8s_translation(&base, &allow_any, &managed);
    assert_eq!(
        mesh_of(&overridden).outbound_traffic_policy,
        Some(OutboundTrafficPolicy::AllowAny)
    );
    let restored = merge_k8s_translation(&overridden, &authoritative_empty_translation(), &managed);
    assert_eq!(
        mesh_of(&restored).outbound_traffic_policy,
        Some(OutboundTrafficPolicy::RegistryOnly)
    );

    // A ConfigMap with no declared mode leaves the base value alone.
    let no_mode = authoritative_translation(&[
        istio_mesh_config_map("defaultProviders: {}"),
        service_entry("default", "api", "api.example.com"),
    ]);
    let kept = merge_k8s_translation(&base, &no_mode, &managed);
    assert_eq!(
        mesh_of(&kept).outbound_traffic_policy,
        Some(OutboundTrafficPolicy::RegistryOnly)
    );
}

// ── Root-namespace ext-authz providers ───────────────────────────────────

/// The root-namespace `istio` ConfigMap declaring one HTTP ext-authz provider.
fn ext_authz_mesh_config_map() -> K8sObject {
    object(
        "v1",
        "ConfigMap",
        "istio-system",
        "istio",
        json!({ "data": { "mesh": r#"
extensionProviders:
- name: lab-authz
  envoyExtAuthzHttp:
    service: ext-authz.istio-system.svc.cluster.local
    port: 8000
    scheme: https
"# } }),
    )
}

/// An `action: CUSTOM` AuthorizationPolicy delegating `/admin` to `lab-authz`.
fn custom_authorization_policy(namespace: &str) -> K8sObject {
    object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        namespace,
        "delegate-admin",
        json!({
            "action": "CUSTOM",
            "provider": {"name": "lab-authz"},
            "rules": [{"to": [{"operation": {"paths": ["/admin"]}}]}]
        }),
    )
}

/// A non-Kubernetes (native / file) ext-authz provider for the base layer.
fn base_ext_authz_provider(name: &str, service: &str) -> MeshExtAuthzProvider {
    serde_json::from_value(json!({
        "name": name,
        "service": service,
        "port": 9000,
        "tls": true,
        "timeout_ms": 500,
        "status_on_error": 403
    }))
    .expect("valid ext-authz provider fixture")
}

fn provider_names(mesh: &MeshConfig) -> Vec<&str> {
    mesh.ext_authz_providers
        .iter()
        .map(|provider| provider.name.as_str())
        .collect()
}

fn unbound_custom_errors(mesh: &MeshConfig) -> Vec<String> {
    mesh.validate()
        .into_iter()
        .filter(|error| error.contains("not declared in meshConfig.extensionProviders"))
        .collect()
}

#[test]
fn kubernetes_custom_policy_provider_reaches_the_published_mesh() {
    // A CUSTOM policy is published only together with the provider it binds:
    // the data plane refuses (and keeps its previous slice for) any slice whose
    // CUSTOM rule names a provider the slice does not carry, which would leave
    // the delegation unenforced and freeze every later policy change.
    let translation = authoritative_translation(&[
        ext_authz_mesh_config_map(),
        custom_authorization_policy("default"),
    ]);
    assert_eq!(
        provider_names(mesh_of(&translation)),
        vec!["lab-authz"],
        "precondition: the translator binds the root-namespace provider"
    );
    let managed = managed(&["default", "istio-system"]);

    let published = merge_k8s_translation(&GatewayConfig::default(), &translation, &managed);

    let mesh = mesh_of(&published);
    assert!(
        mesh.mesh_policies
            .iter()
            .any(|policy| policy.name == "delegate-admin"),
        "the CUSTOM policy is published"
    );
    assert_eq!(
        provider_names(mesh),
        vec!["lab-authz"],
        "the provider the CUSTOM policy binds must be published with it"
    );
    assert_eq!(
        unbound_custom_errors(mesh),
        Vec::<String>::new(),
        "the published mesh must never carry an unbound CUSTOM policy"
    );

    let withdrawn = merge_k8s_translation(&published, &authoritative_empty_translation(), &managed);
    assert!(
        withdrawn
            .mesh
            .as_deref()
            .is_none_or(|mesh| mesh.ext_authz_providers.is_empty()),
        "withdrawing the CUSTOM policy withdraws the Kubernetes-bound provider"
    );
}

#[test]
fn kubernetes_ext_authz_providers_layer_by_name_over_another_sources_providers() {
    let base = other_source_config(MeshConfig {
        ext_authz_providers: vec![
            base_ext_authz_provider("file-authz", "file-authz.example.internal"),
            base_ext_authz_provider("lab-authz", "stale.example.internal"),
        ],
        ..MeshConfig::default()
    });
    let managed = managed(&["default", "istio-system"]);
    let translation = authoritative_translation(&[
        ext_authz_mesh_config_map(),
        custom_authorization_policy("default"),
    ]);

    let published = merge_k8s_translation(&base, &translation, &managed);

    let mesh = mesh_of(&published);
    assert_eq!(
        provider_names(mesh),
        vec!["file-authz", "lab-authz"],
        "another source's provider survives and a same-named one is replaced, never duplicated"
    );
    let lab = mesh
        .ext_authz_providers
        .iter()
        .find(|provider| provider.name == "lab-authz")
        .expect("Kubernetes provider published");
    assert_eq!(
        lab.service, "ext-authz.istio-system.svc.cluster.local",
        "Kubernetes wins a same-name collision while its overlay is present"
    );
    assert_eq!(unbound_custom_errors(mesh), Vec::<String>::new());

    let withdrawn = merge_k8s_translation(&published, &authoritative_empty_translation(), &managed);
    assert_eq!(
        mesh_of(&withdrawn).ext_authz_providers,
        mesh_of(&base).ext_authz_providers,
        "a Kubernetes withdrawal restores the base providers exactly"
    );
}

// ── Watch-scope shrink ────────────────────────────────────────────────────

#[test]
fn watch_scope_shrink_withdraws_kubernetes_objects_and_keeps_other_sources() {
    // `beta` is dropped from the watch scope between rounds. Its previously
    // published Kubernetes objects must still be withdrawn rather than
    // stranded — and the other source's object in the STILL-managed `alpha`
    // namespace must survive, because withdrawal keys on object identity, not
    // on whether a namespace is managed.
    let base = other_source_config(MeshConfig {
        services: vec![native_mesh_service("alpha", "native-svc")],
        ..MeshConfig::default()
    });
    let populated = authoritative_translation(&[
        service_entry("alpha", "api", "api.example.com"),
        service_entry("beta", "cdn", "cdn.example.com"),
    ]);
    let active = merge_k8s_translation(&base, &populated, &managed(&["alpha", "beta"]));
    assert_eq!(mesh_of(&active).service_entries.len(), 2);

    let withdrawn = merge_k8s_translation(
        &active,
        &authoritative_empty_translation(),
        &managed(&["alpha"]),
    );

    let mesh = mesh_of(&withdrawn);
    assert!(
        mesh.service_entries.is_empty(),
        "objects in a namespace that left the managed set must still be withdrawn"
    );
    assert_eq!(
        service_names(mesh, "alpha"),
        vec!["native-svc".to_string()],
        "shrinking the watch scope must not disturb another source's object"
    );
}

#[test]
fn watch_scope_shrink_withdraws_objects_outside_every_service_namespace() {
    // Waypoint bindings and root-namespace resources sit in a namespace of
    // their own. Withdrawal must not depend on that namespace still being
    // watched.
    let overlay = MeshConfig {
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "shared-waypoint".to_string(),
            namespace: "mesh-system".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: Vec::new(),
        }],
        services: vec![native_mesh_service("payments", "checkout")],
        ..MeshConfig::default()
    };
    let active = merge_k8s_translation(
        &GatewayConfig::default(),
        &authoritative_overlay(Some(overlay)),
        &managed(&["payments", "mesh-system"]),
    );
    assert_eq!(mesh_of(&active).waypoint_bindings.len(), 1);

    let withdrawn = merge_k8s_translation(
        &active,
        &authoritative_overlay(None),
        &managed(&["payments"]),
    );

    assert!(
        withdrawn.mesh.is_none(),
        "a Kubernetes waypoint binding outside every service namespace must not be stranded"
    );
}

// ── Drift / idempotence ───────────────────────────────────────────────────

#[test]
fn republishing_the_same_snapshot_replaces_rather_than_duplicates() {
    let base = other_source_config(MeshConfig {
        services: vec![native_mesh_service("default", "native-svc")],
        ..MeshConfig::default()
    });
    let populated =
        authoritative_translation(&[service_entry("default", "api", "api.example.com")]);
    let managed = managed(&["default"]);

    let first = merge_k8s_translation(&base, &populated, &managed);
    let second = merge_k8s_translation(&first, &populated, &managed);
    let third = merge_k8s_translation(&second, &populated, &managed);

    let mesh = mesh_of(&third);
    assert_eq!(
        mesh.service_entries.len(),
        1,
        "a re-published Kubernetes object must replace its predecessor, not stack on it"
    );
    assert_eq!(
        service_names(mesh, "default"),
        vec!["native-svc".to_string()],
        "repeated publishes must not duplicate or drop the other source's object"
    );
    assert_eq!(
        mesh_of(&first).services,
        mesh.services,
        "idempotent publishes must converge on one composed view"
    );
}

/// A VirtualService whose `tcp[]` block weights two destinations. Weighted L4
/// splits materialize a generated `istio-vs-l4-upstream-*` upstream.
fn weighted_l4_virtual_service(weights: &[u32]) -> K8sObject {
    let route: Vec<Value> = weights
        .iter()
        .enumerate()
        .map(|(index, weight)| {
            json!({
                "destination": {
                    "host": format!("mysql-v{}.default.svc.cluster.local", index + 1),
                    "port": {"number": 3306}
                },
                "weight": weight,
            })
        })
        .collect();
    object(
        "networking.istio.io/v1beta1",
        "VirtualService",
        "default",
        "db-split",
        json!({
            "hosts": ["db.example.com"],
            "tcp": [{"match": [{"port": 3306}], "route": route}],
        }),
    )
}

fn l4_upstreams(config: &GatewayConfig) -> Vec<&Upstream> {
    config
        .upstreams
        .iter()
        .filter(|upstream| upstream.id.starts_with("istio-vs-l4-upstream-"))
        .collect()
}

#[test]
fn republishing_a_weighted_l4_virtual_service_replaces_its_generated_upstream() {
    // Generated `istio-vs-l4-upstream-*` ids must be recognized as
    // Kubernetes-managed. A prefix missing from the managed list is never
    // withdrawn before the translation is layered back on, so every compose
    // appends another copy: unbounded growth in the published snapshot, a
    // spurious content change (and republication to every DP) on each
    // reconcile, and a deleted VirtualService that never gives its upstream
    // back.
    let managed = managed(&["default"]);
    let populated = authoritative_translation(&[weighted_l4_virtual_service(&[80, 20])]);
    assert_eq!(
        l4_upstreams(&populated).len(),
        1,
        "the weighted tcp[] split must translate to exactly one generated upstream"
    );

    let first = merge_k8s_translation(&GatewayConfig::default(), &populated, &managed);
    let second = merge_k8s_translation(&first, &populated, &managed);
    let third = merge_k8s_translation(&second, &populated, &managed);
    assert_eq!(
        l4_upstreams(&third).len(),
        1,
        "re-publishing the same VirtualService must replace its upstream, not stack copies"
    );

    let updated = authoritative_translation(&[weighted_l4_virtual_service(&[20, 80])]);
    let after_update = merge_k8s_translation(&third, &updated, &managed);
    let live = l4_upstreams(&after_update);
    assert_eq!(
        live.len(),
        1,
        "a weight change must replace the prior generation, not leave it behind"
    );
    assert_eq!(
        live[0]
            .targets
            .iter()
            .map(|target| target.weight)
            .collect::<Vec<_>>(),
        vec![20, 80],
        "the surviving upstream must carry the updated weights"
    );

    let withdrawn =
        merge_k8s_translation(&after_update, &authoritative_empty_translation(), &managed);
    assert!(
        l4_upstreams(&withdrawn).is_empty(),
        "deleting the VirtualService must withdraw its generated weighted L4 upstream"
    );
}

#[test]
fn repeated_empty_snapshots_are_idempotent_and_publish_once() {
    let populated =
        authoritative_translation(&[service_entry("default", "api", "api.example.com")]);
    let empty = authoritative_empty_translation();
    let managed = managed(&["default"]);

    let config_arc = ArcSwap::from_pointee(GatewayConfig::default());
    assert!(
        swap_merged_k8s_translation(&config_arc, &populated, &managed, None).is_some(),
        "the first non-empty publication must commit"
    );

    let withdrawal = swap_merged_k8s_translation(&config_arc, &empty, &managed, None)
        .expect("the withdrawal must commit exactly once");
    assert!(withdrawal.mesh.is_none());

    assert!(
        swap_merged_k8s_translation(&config_arc, &empty, &managed, None).is_none(),
        "a repeated empty snapshot is a no-op — no re-publication, no broadcast"
    );
    assert!(config_arc.load().mesh.is_none());
}

#[test]
fn withdrawal_publishes_one_complete_snapshot() {
    let populated =
        authoritative_translation(&[service_entry("default", "api", "api.example.com")]);
    let empty = authoritative_empty_translation();
    let managed = managed(&["default"]);
    let base = other_source_config(MeshConfig {
        services: vec![native_mesh_service("default", "native-svc")],
        ..MeshConfig::default()
    });

    let config_arc = ArcSwap::from_pointee(base);
    swap_merged_k8s_translation(&config_arc, &populated, &managed, None)
        .expect("initial publication");

    // An in-flight consumer holding the pre-withdrawal snapshot.
    let in_flight = config_arc.load_full();
    assert_eq!(mesh_of(&in_flight).service_entries.len(), 1);

    swap_merged_k8s_translation(&config_arc, &empty, &managed, None)
        .expect("withdrawal publication");

    assert_eq!(
        mesh_of(&in_flight).service_entries.len(),
        1,
        "the in-flight snapshot must stay complete — never partially withdrawn"
    );
    let published = config_arc.load_full();
    assert!(
        mesh_of(&published).service_entries.is_empty(),
        "the next load must see the complete post-withdrawal snapshot"
    );
    assert_eq!(
        service_names(mesh_of(&published), "default"),
        vec!["native-svc".to_string()],
        "the same-namespace object owned by another source must survive publication"
    );
}

// ── CP full-reload re-merge (overlay slot) ────────────────────────────────

#[test]
fn overlay_slot_does_not_resurrect_an_authoritatively_withdrawn_mesh() {
    let overlay_slot = empty_k8s_overlay_slot();
    let managed = managed(&["default"]);

    store_accepted_k8s_overlay(
        &overlay_slot,
        authoritative_translation(&[service_entry("default", "api", "api.example.com")]),
        managed.clone(),
        None,
    );
    assert!(
        compose_db_with_k8s_overlay(&GatewayConfig::default(), &overlay_slot)
            .mesh
            .is_some(),
        "the accepted overlay must supply mesh on a CP full reload"
    );

    store_accepted_k8s_overlay(
        &overlay_slot,
        authoritative_empty_translation(),
        managed,
        None,
    );

    assert!(
        compose_db_with_k8s_overlay(&GatewayConfig::default(), &overlay_slot)
            .mesh
            .is_none(),
        "a CP full reload must not resurrect a withdrawn Kubernetes mesh overlay"
    );
}

#[test]
fn overlay_slot_compose_preserves_same_namespace_mesh_from_a_non_kubernetes_base() {
    // Production CP DB full loads clear `mesh` before overlay re-merge; this
    // exercises `compose_db_with_k8s_overlay` with a synthetic non-Kubernetes
    // mesh base to pin the helper's retained-base contract.
    let overlay_slot = empty_k8s_overlay_slot();
    let managed = managed(&["default"]);
    let non_kubernetes_base = other_source_config(MeshConfig {
        services: vec![native_mesh_service("default", "native-svc")],
        ..MeshConfig::default()
    });
    let objects = [
        service(),
        service_entry("default", "api", "api.example.com"),
    ];

    store_accepted_k8s_overlay(
        &overlay_slot,
        authoritative_translation(&objects),
        managed.clone(),
        None,
    );
    let composed = compose_db_with_k8s_overlay(&non_kubernetes_base, &overlay_slot);
    assert_eq!(
        service_names(mesh_of(&composed), "default"),
        vec!["native-svc".to_string(), "reviews".to_string()],
        "the overlay must layer onto the non-Kubernetes mesh base, not replace it"
    );

    store_accepted_k8s_overlay(
        &overlay_slot,
        authoritative_empty_translation(),
        managed,
        None,
    );
    let withdrawn = compose_db_with_k8s_overlay(&non_kubernetes_base, &overlay_slot);

    let mesh = mesh_of(&withdrawn);
    assert_eq!(
        service_names(mesh, "default"),
        vec!["native-svc".to_string()],
        "a withdrawal after compose must keep the non-Kubernetes mesh base in that namespace"
    );
    assert!(mesh.service_entries.is_empty());
}

#[test]
fn overlay_slot_compose_restores_a_non_kubernetes_object_the_overlay_shadowed() {
    let overlay_slot = empty_k8s_overlay_slot();
    let managed = managed(&["default"]);
    let base_service = MeshService {
        cluster_ips: vec!["10.96.0.7".to_string()],
        name: "reviews".to_string(),
        namespace: "default".to_string(),
        ports: Vec::new(),
        workloads: Vec::new(),
        protocol_overrides: HashMap::new(),
        uid: None,
        allow_path_parameters: false,
    };
    let non_kubernetes_base = other_source_config(MeshConfig {
        services: vec![base_service.clone()],
        ..MeshConfig::default()
    });

    store_accepted_k8s_overlay(
        &overlay_slot,
        authoritative_translation(&[service()]),
        managed.clone(),
        None,
    );
    let composed = compose_db_with_k8s_overlay(&non_kubernetes_base, &overlay_slot);
    assert_eq!(mesh_of(&composed).services.len(), 1);
    assert!(mesh_of(&composed).services[0].cluster_ips.is_empty());

    store_accepted_k8s_overlay(
        &overlay_slot,
        authoritative_empty_translation(),
        managed,
        None,
    );
    let withdrawn = compose_db_with_k8s_overlay(&non_kubernetes_base, &overlay_slot);

    assert_eq!(mesh_of(&withdrawn).services, vec![base_service]);
}

// ── Workload identity tiers ───────────────────────────────────────────────

/// A `Workload` whose identity-bearing fields are all set independently.
///
/// `pod_uid` is passed through VERBATIM — including `Some("")`, which the
/// native / file / xDS sources can deserialize — because an empty UID must
/// reach the FALLBACK identity tier rather than becoming a real pod identity.
fn workload(
    namespace: &str,
    service_account: &str,
    addresses: &[&str],
    pod_uid: Option<&str>,
    service_name: &str,
) -> Workload {
    let uri = format!("spiffe://cluster.local/ns/{namespace}/sa/{service_account}");
    Workload {
        spiffe_id: SpiffeId::new(uri).expect("test spiffe id"),
        selector: WorkloadSelector::default(),
        service_name: service_name.to_string(),
        service_namespace: None,
        addresses: addresses.iter().map(|addr| addr.to_string()).collect(),
        ports: Vec::new(),
        trust_domain: TrustDomain::new("cluster.local").expect("test trust domain"),
        namespace: namespace.to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some(service_account.to_string()),
        pod_uid: pod_uid.map(str::to_string),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn mesh_with_workloads(workloads: Vec<Workload>) -> MeshConfig {
    MeshConfig {
        workloads,
        ..MeshConfig::default()
    }
}

/// Compose a non-Kubernetes base mesh with an authoritative Kubernetes overlay.
fn compose_workloads(base: &MeshConfig, overlay: Option<MeshConfig>) -> GatewayConfig {
    merge_k8s_translation(
        &other_source_config(base.clone()),
        &authoritative_overlay(overlay),
        &managed(&["default"]),
    )
}

fn workload_names(config: &GatewayConfig) -> Vec<&str> {
    mesh_of(config)
        .workloads
        .iter()
        .map(|workload| workload.service_name.as_str())
        .collect()
}

const POD_A: &str = "11111111-1111-4111-8111-111111111111";
const POD_B: &str = "22222222-2222-4222-8222-222222222222";

/// A Kubernetes Pod UID is the STABLE identity of that logical workload: its
/// addresses, SPIFFE id, service account and service name all legitimately
/// change while the same Pod object is reconciled. Folding any of those into
/// the identity key would stop the overlay from shadowing the base snapshot's
/// copy of the pod, leaving two logical copies of it in the composed mesh.
#[test]
fn a_pod_backed_workload_is_identified_by_its_pod_uid_alone() {
    let base_workload = workload(
        "default",
        "reviews",
        &["10.0.0.1"],
        Some(POD_A),
        "reviews-base-v1",
    );
    let base = mesh_with_workloads(vec![base_workload]);
    let k8s = workload(
        "default",
        "reviews-rotated",
        &["10.0.0.9", "fd00::9"],
        Some(POD_A),
        "reviews-k8s-v2",
    );
    let overlay = mesh_with_workloads(vec![k8s.clone()]);

    let composed = compose_workloads(&base, Some(overlay));

    assert_eq!(
        mesh_of(&composed).workloads,
        vec![k8s],
        "one pod UID is one logical workload: the Kubernetes copy must shadow \
         the base copy even though every other field changed"
    );
}

#[test]
fn withdrawing_a_pod_backed_overlay_restores_the_exact_base_workload() {
    let base_workload = workload(
        "default",
        "reviews",
        &["10.0.0.1"],
        Some(POD_A),
        "reviews-base-v1",
    );
    let base = mesh_with_workloads(vec![base_workload.clone()]);
    let k8s = workload(
        "default",
        "reviews-rotated",
        &["10.0.0.9"],
        Some(POD_A),
        "reviews-k8s-v2",
    );
    let overlay = mesh_with_workloads(vec![k8s]);

    let active = compose_workloads(&base, Some(overlay));
    assert_eq!(mesh_of(&active).workloads.len(), 1);

    let withdrawn = merge_k8s_translation(
        &active,
        &authoritative_overlay(None),
        &managed(&["default"]),
    );

    assert_eq!(
        mesh_of(&withdrawn).workloads,
        vec![base_workload],
        "withdrawal must restore the base workload the overlay had shadowed"
    );
}

#[test]
fn two_pod_backed_workloads_with_different_uids_coexist() {
    // Identical in every field EXCEPT the pod UID.
    let base_workload = workload(
        "default",
        "reviews",
        &["10.0.0.1"],
        Some(POD_A),
        "reviews-same-fields",
    );
    let base = mesh_with_workloads(vec![base_workload]);
    let k8s = workload(
        "default",
        "reviews",
        &["10.0.0.1"],
        Some(POD_B),
        "reviews-same-fields",
    );
    let overlay = mesh_with_workloads(vec![k8s]);

    let composed = compose_workloads(&base, Some(overlay));

    assert_eq!(
        mesh_of(&composed).workloads.len(),
        2,
        "two distinct pods must coexist even when every other field matches"
    );
}

/// WorkloadEntry / VM / native / xDS workloads carry no pod identity, and
/// `Workload` has no resource name to key on, so the fallback tier must keep
/// two workloads that share a service account — and therefore a SPIFFE id —
/// distinct.
#[test]
fn non_pod_workloads_sharing_a_spiffe_identity_coexist_when_addresses_differ() {
    let base_workload = workload("default", "vm-sa", &["10.1.0.1"], None, "legacy-vm-alpha");
    let base = mesh_with_workloads(vec![base_workload]);
    let k8s = workload("default", "vm-sa", &["10.1.0.2"], None, "legacy-vm-beta");
    let overlay = mesh_with_workloads(vec![k8s]);

    let composed = compose_workloads(&base, Some(overlay));

    assert_eq!(
        mesh_of(&composed).workloads.len(),
        2,
        "a shared service account must not collapse two distinct non-pod workloads"
    );
}

#[test]
fn an_empty_pod_uid_falls_back_instead_of_becoming_a_pod_identity() {
    // Two uid-less workloads differing only by address. Normalizing `Some("")`
    // into the pod tier would give both the same key and silently drop one.
    let empty_uid = workload(
        "default",
        "vm-sa",
        &["10.1.0.1"],
        Some(""),
        "legacy-empty-uid",
    );
    let absent_uid = workload("default", "vm-sa", &["10.1.0.2"], None, "legacy-absent-uid");
    let unrelated = mesh_with_workloads(vec![empty_uid, absent_uid]);
    assert_eq!(
        unrelated.object_identities().len(),
        2,
        "an empty pod UID must not collapse unrelated non-pod workloads"
    );

    let empty_base = mesh_with_workloads(Vec::new());
    let composed = compose_workloads(&empty_base, Some(unrelated.clone()));
    assert_eq!(mesh_of(&composed).workloads.len(), 2);

    // An absent and an explicitly empty UID are the SAME (fallback) tier, so a
    // matching SPIFFE id plus addresses still shadows.
    let reauthoring = workload("default", "vm-sa", &["10.1.0.1"], None, "legacy-reauthored");
    let shadowing = mesh_with_workloads(vec![reauthoring]);
    let reauthored = compose_workloads(&unrelated, Some(shadowing));
    assert_eq!(
        workload_names(&reauthored),
        vec!["legacy-absent-uid", "legacy-reauthored"],
        "an absent and an explicitly empty pod UID share one identity tier"
    );

    // A fallback identity must never collide with a pod identity.
    let twin = workload(
        "default",
        "vm-sa",
        &["10.1.0.1"],
        Some(POD_A),
        "pod-backed-twin",
    );
    let pod_backed = mesh_with_workloads(vec![twin]);
    let mixed = compose_workloads(&unrelated, Some(pod_backed));
    assert_eq!(
        mesh_of(&mixed).workloads.len(),
        3,
        "a pod-backed workload must never shadow a uid-less one that happens to \
         share its SPIFFE id and addresses"
    );
}

// ── Ownership-accounting coverage guard ───────────────────────────────────

/// One object in EVERY namespaced [`MeshConfig`] collection.
///
/// `key_suffix` varies the objects' IDENTITY (so base and overlay objects can
/// be made distinct or made to collide) while `marker` varies a NON-identity
/// field (so a collision's winner is observable). `waypoint_bindings` is
/// deliberately placed in a different namespace from everything else: a
/// waypoint binding's own namespace routinely differs from the namespaces of
/// the services it governs.
fn all_collections(key_suffix: &str, marker: &str) -> MeshConfig {
    let name = |kind: &str| format!("{kind}-{key_suffix}");
    let uri = format!("spiffe://cluster.local/ns/shared/sa/{key_suffix}");
    let spiffe_id = SpiffeId::new(uri).expect("test spiffe id");
    let trust_domain = TrustDomain::new("cluster.local").expect("test trust domain");
    let scope = PolicyScope::Namespace {
        namespace: marker.to_string(),
    };
    let origin = MeshCorsOriginMatch::Exact(format!("https://{marker}.example.com"));
    MeshConfig {
        workloads: vec![Workload {
            spiffe_id,
            selector: WorkloadSelector::default(),
            service_name: marker.to_string(),
            service_namespace: None,
            addresses: Vec::new(),
            ports: Vec::new(),
            trust_domain,
            namespace: "shared".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        services: vec![MeshService {
            cluster_ips: vec![marker.to_string()],
            name: name("service"),
            namespace: "shared".to_string(),
            ports: Vec::new(),
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        mesh_policies: vec![MeshPolicy {
            name: name("policy"),
            namespace: "shared".to_string(),
            scope: scope.clone(),
            rules: Vec::new(),
        }],
        peer_authentications: vec![PeerAuthentication {
            name: name("peer-auth"),
            namespace: "shared".to_string(),
            scope: PolicyScope::Namespace {
                namespace: "shared".to_string(),
            },
            mtls_mode: MtlsMode::default(),
            port_overrides: HashMap::new(),
        }],
        service_entries: vec![ServiceEntry {
            name: name("service-entry"),
            namespace: "shared".to_string(),
            hosts: vec![format!("{marker}.example.com")],
            endpoints: Vec::new(),
            resolution: Default::default(),
            location: Default::default(),
            ports: Vec::new(),
            export_to: Vec::new(),
            workload_selector: None,
        }],
        request_authentications: vec![MeshRequestAuthentication {
            refused: false,
            name: name("request-auth"),
            namespace: "shared".to_string(),
            scope: scope.clone(),
            jwt_rules: Vec::new(),
        }],
        telemetry_resources: vec![MeshTelemetryResource {
            name: name("telemetry"),
            namespace: "shared".to_string(),
            scope,
            config: MeshTelemetryConfig::default(),
        }],
        destination_rules: vec![MeshDestinationRule {
            name: name("destination-rule"),
            namespace: "shared".to_string(),
            host: "shared.example.com".to_string(),
            traffic_policy: None,
            port_level_settings: HashMap::new(),
            subsets: Vec::new(),
            export_to: vec!["*".to_string()],
        }],
        virtual_service_cors_policies: vec![MeshVirtualServiceCorsPolicy {
            name: name("cors"),
            namespace: "shared".to_string(),
            host: "shared.example.com".to_string(),
            export_to: Vec::new(),
            cors: MeshCorsPolicy {
                allowed_origins: vec![origin],
                allowed_methods: Vec::new(),
                allowed_headers: Vec::new(),
                exposed_headers: Vec::new(),
                max_age_seconds: None,
                allow_credentials: None,
                unmatched_preflights: None,
            },
        }],
        virtual_service_http_routes: vec![MeshVirtualServiceHttpRoutes {
            name: name("http-routes"),
            namespace: "shared".to_string(),
            export_to: Vec::new(),
            proxy_ids: vec![format!("istio-vs-shared-{marker}-0")],
            authorized_cross_namespace_targets: Vec::new(),
        }],
        proxy_configs: vec![MeshProxyConfig {
            name: name("proxy-config"),
            namespace: "shared".to_string(),
            image: Some(marker.to_string()),
            ..MeshProxyConfig::default()
        }],
        sidecars: vec![MeshSidecar {
            name: name("sidecar"),
            namespace: "shared".to_string(),
            workload_selector: None,
            egress_inherits_defaults: marker == "k8s",
            egress: Vec::new(),
            ingress_declared: false,
            ingress: Vec::new(),
            outbound_traffic_policy: None,
        }],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: name("waypoint"),
            namespace: "mesh-system".to_string(),
            waypoint_for: marker.to_string(),
            gateway_class_name: None,
            services: Vec::new(),
        }],
        ..MeshConfig::default()
    }
}

/// Per-collection object counts, in the order [`MeshConfig`] declares them.
fn collection_counts(mesh: &MeshConfig) -> [usize; 13] {
    [
        mesh.workloads.len(),
        mesh.services.len(),
        mesh.mesh_policies.len(),
        mesh.peer_authentications.len(),
        mesh.service_entries.len(),
        mesh.request_authentications.len(),
        mesh.telemetry_resources.len(),
        mesh.destination_rules.len(),
        mesh.virtual_service_cors_policies.len(),
        mesh.virtual_service_http_routes.len(),
        mesh.proxy_configs.len(),
        mesh.sidecars.len(),
        mesh.waypoint_bindings.len(),
    ]
}

/// Exhaustively destructures [`MeshConfig`] so a new field cannot be added
/// without deciding whether it participates in Kubernetes overlay ownership,
/// then proves every namespaced collection is actually wired in.
///
/// A new NAMESPACED collection must reach `MeshConfig::object_namespaces`,
/// `MeshConfig::object_identities`, and `MeshConfig::overlay_objects_from`, or
/// it will silently survive a Kubernetes withdrawal. A new mesh-GLOBAL block is
/// deliberately left alone by the merge (the Kubernetes translator produces
/// none).
#[test]
fn mesh_config_fields_are_accounted_for_in_overlay_ownership() {
    let MeshConfig {
        istio_root_namespace: _,
        // Namespaced, Kubernetes-ownable collections.
        workloads: _,
        services: _,
        mesh_policies: _,
        peer_authentications: _,
        service_entries: _,
        request_authentications: _,
        telemetry_resources: _,
        destination_rules: _,
        virtual_service_cors_policies: _,
        virtual_service_http_routes: _,
        proxy_configs: _,
        sidecars: _,
        waypoint_bindings: _,
        // Root-namespace meshConfig ext-authz providers (issue #3235): not a
        // namespaced collection, but the Kubernetes translator DOES produce
        // them for admitted CUSTOM policies, so `overlay_objects_from` layers
        // them keyed by provider name (covered by the ext-authz tests above).
        ext_authz_providers: _,
        // Mesh-global blocks: not namespaced collections, so the overlay never
        // layers or withdraws them by object identity. `outbound_traffic_policy`
        // is read from the root-namespace `istio` ConfigMap and layered by
        // `merge_k8s_mesh_overlay` itself (issue #7808); the rest are never
        // produced by the Kubernetes translator.
        trust_bundles: _,
        multi_cluster: _,
        outbound_traffic_policy: _,
        extension_configs: _,
        // Runtime-only back-projections: derived per slice, never source-owned,
        // always default on a control-plane snapshot.
        node_waypoint_assertors: _,
        node_waypoint_capture_destinations: _,
        node_waypoint_capture_peer_authentications: _,
        node_waypoint_capture_mesh_policies: _,
        node_waypoint_capture_inventory_state: _,
        local_inbound_services: _,
        local_ingress_listeners: _,
        sidecar_ingress_declared: _,
        declared_ingress_http_ports: _,
        local_ingress_authority_aliases: _,
        local_inbound_tcp_routes: _,
        local_workload_addresses: _,
        sidecar_ingress_bind_overrides: _,
        // EgressGateway external-UDP relay admissions and the source-side
        // captured-UDP routes that originate them (issue #3263): both are
        // rebuilt from the slice on every mesh apply, never Kubernetes-owned.
        egress_udp_destinations: _,
        external_udp_egress_routes: _,
        // Authenticated inbound CONNECT termination scope (issue #4150) and
        // the own-address port bound that narrows its loopback / own-local-IP
        // arms (issue #4249): resolved per slice from the topology, never
        // Kubernetes-owned.
        inbound_relay_destinations: _,
        inbound_relay_node_waypoint_hops: _,
        inbound_relay_admits_accepted_local_address: _,
        inbound_relay_admits_loopback_namespace: _,
        inbound_relay_own_address_ports: _,
        // Sidecar HTTP application ports, and matched HTTP routes, a bare
        // CONNECT may not relay (issue #6110): set by the inbound materializer
        // per apply.
        sidecar_inbound_http_app_ports: _,
        sidecar_inbound_refuses_matched_http_connect: _,
        // Live handle to the node-agent's enrolled-pod registry (issue #4249):
        // installed by the mesh serving runtime, never Kubernetes-owned.
        inbound_relay_node_local_registry: _,
        // ServiceWaypoint L7 bound-Service surface (issue #7500): materialized
        // from the slice on every mesh apply, never Kubernetes-owned.
        service_waypoint_l7_bindings: _,
        service_waypoint_l7_inventory: _,
        // CP-only authoritative Service identity set captured before namespace
        // narrowing for ServiceWaypoint multi-host VirtualService host pruning
        // (issue #7501): runtime-only, never serialized or Kubernetes-owned.
        service_waypoint_authoritative_service_identities: _,
        // Which VirtualService L4 route listeners a data plane opens and where
        // they bind: rebuilt on every mesh preparation, never Kubernetes-owned.
        stream_listener_refusals: _,
        virtual_service_l4_binds: _,
    } = MeshConfig::default();

    // Every namespaced collection is visible to the ownership accounting.
    let base = all_collections("base", "base");
    assert_eq!(
        base.object_identities().len(),
        13,
        "every namespaced collection must contribute exactly one identity"
    );
    assert_eq!(
        base.object_namespaces(),
        managed(&["mesh-system", "shared"]),
        "an object outside the service namespaces must still be accounted for"
    );

    // Distinct identities: the overlay ADDS to every collection. A collection
    // missing from `overlay_objects_from` would keep only its base object.
    let mut composed = base.clone();
    composed.overlay_objects_from(&all_collections("k8s", "k8s"));
    assert_eq!(
        collection_counts(&composed),
        [2; 13],
        "every namespaced collection must be layered, not skipped"
    );

    // Colliding identities: the overlay WINS in every collection.
    let overlay = all_collections("base", "k8s");
    let mut collided = base.clone();
    collided.overlay_objects_from(&overlay);
    assert_eq!(
        collection_counts(&collided),
        [1; 13],
        "a same-key collision must resolve to one object per collection"
    );
    assert_eq!(
        collided, overlay,
        "Kubernetes must deterministically win every same-key collision"
    );
}

#[test]
fn every_namespaced_collection_is_withdrawn_and_restores_its_base() {
    let base = all_collections("base", "base");
    let managed = managed(&["shared", "mesh-system"]);
    let active = merge_k8s_translation(
        &other_source_config(base.clone()),
        &authoritative_overlay(Some(all_collections("k8s", "k8s"))),
        &managed,
    );
    assert_eq!(collection_counts(mesh_of(&active)), [2; 13]);

    let withdrawn = merge_k8s_translation(&active, &authoritative_overlay(None), &managed);

    assert_eq!(
        mesh_of(&withdrawn),
        &base,
        "a Kubernetes withdrawal must restore every collection's base layer exactly"
    );
}
