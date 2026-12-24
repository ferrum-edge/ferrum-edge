//! The Kubernetes publication step never hands a data plane a namespace view
//! it refuses (issue #8052).
//!
//! The translator arbitrates conflicts between route objects. This publish
//! gate is the backstop for what it cannot attribute, such as a Kubernetes
//! route that collides with a database-authored proxy: each namespace view
//! the translation changes runs the CP's rejecting contract, and a failing
//! namespace keeps its last accepted Kubernetes resources while every other
//! namespace still publishes.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, K8sPublication, empty_k8s_overlay_slot,
    publish_k8s_reconcile, store_accepted_k8s_overlay, swap_merged_k8s_translation,
    with_k8s_overlay_admission_stats,
};
use ferrum_edge::config::types::{
    FrontendTlsCertificateSource, GatewayConfig, K8sMeshOverlay, PluginConfig, Proxy,
};
use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
use ferrum_edge::modes::mesh::config::{
    MeshConfig, MeshService, MeshVirtualServiceHttpRoutes, MeshWaypointServiceRef,
};
use serde_json::json;
use tokio::sync::broadcast;

const DB_PROXY: &str = "db-api";
const FERRUM_ROUTE: &str = "istio-vs-ferrum-api-0";
const TEAM_B_ROUTE: &str = "istio-vs-team-b-web-0";

fn proxy(id: &str, namespace: &str, hosts: &[&str], listen_path: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "hosts": hosts,
        "listen_path": listen_path,
        "backend_scheme": "http",
        "backend_host": format!("{id}.backend"),
        "backend_port": 8080,
    }))
    .expect("proxy fixture")
}

/// A database-authored proxy in `ferrum` owning `api.example.com/api`.
fn active_with_db_proxy() -> GatewayConfig {
    let mut config = GatewayConfig {
        proxies: vec![proxy(DB_PROXY, "ferrum", &["api.example.com"], "/api")],
        ..GatewayConfig::default()
    };
    config.normalize_fields();
    config
}

/// A translation with one route in `ferrum` (on `ferrum_path` for
/// `api.example.com`) and one in `team-b` (on `team_b_path`).
fn translation(ferrum_path: &str, team_b_path: &str) -> GatewayConfig {
    GatewayConfig {
        proxies: vec![
            proxy(FERRUM_ROUTE, "ferrum", &["api.example.com"], ferrum_path),
            proxy(TEAM_B_ROUTE, "team-b", &["web.example.com"], team_b_path),
        ],
        ..GatewayConfig::default()
    }
}

struct Harness {
    gate: CpPublicationGate,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: Arc<NamespaceBroadcasts>,
    dp_registry: Arc<DpNodeRegistry>,
    cp_scope: CpScope,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: Arc<MeshNodeRegistry>,
    managed: BTreeSet<String>,
}

impl Harness {
    fn new(active: GatewayConfig) -> Self {
        let (mesh_tx, _) = broadcast::channel(64);
        Self {
            gate: CpPublicationGate::new(),
            config_arc: Arc::new(ArcSwap::from_pointee(active)),
            overlay_slot: empty_k8s_overlay_slot(),
            broadcasts: Arc::new(NamespaceBroadcasts::new(64)),
            dp_registry: Arc::new(DpNodeRegistry::new()),
            cp_scope: CpScope::Set(HashSet::from(["ferrum".to_string(), "team-b".to_string()])),
            mesh_tx,
            mesh_registry: Arc::new(MeshNodeRegistry::new()),
            managed: BTreeSet::from(["ferrum".to_string(), "team-b".to_string()]),
        }
    }

    fn publish(&self, translation: &GatewayConfig) -> Option<Arc<GatewayConfig>> {
        self.publication(translation).config
    }

    /// The namespaces this publication held on their last accepted resources.
    fn held(&self, translation: &GatewayConfig) -> Vec<String> {
        self.publication(translation)
            .held_namespaces
            .into_iter()
            .collect()
    }

    fn publication(&self, translation: &GatewayConfig) -> K8sPublication {
        publish_k8s_reconcile(
            &self.gate,
            self.config_arc.as_ref(),
            &self.overlay_slot,
            translation,
            &self.managed,
            "ferrum",
            self.broadcasts.as_ref(),
            self.dp_registry.as_ref(),
            &self.cp_scope,
            &self.mesh_tx,
            self.mesh_registry.as_ref(),
            None,
            None,
        )
    }

    fn live_path(&self, id: &str) -> Option<String> {
        self.config_arc
            .load()
            .proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .and_then(|proxy| proxy.listen_path.clone())
    }

    /// Every namespace of the live configuration passes the listen-path
    /// validator a data plane runs on its namespace view.
    fn assert_live_namespaces_accepted(&self) {
        let live = self.config_arc.load_full();
        for namespace in ["ferrum", "team-b"] {
            let view = GatewayConfig {
                proxies: live
                    .proxies
                    .iter()
                    .filter(|proxy| proxy.namespace == namespace)
                    .cloned()
                    .collect(),
                ..GatewayConfig::default()
            };
            assert_eq!(
                view.validate_unique_listen_paths(),
                Ok(()),
                "a data plane of {namespace:?} would refuse the live configuration"
            );
        }
    }
}

#[test]
fn a_conflicting_namespace_keeps_its_last_accepted_routes_while_others_publish() {
    let harness = Harness::new(active_with_db_proxy());
    assert!(harness.publish(&translation("/other", "/b1")).is_some());
    assert_eq!(harness.live_path(FERRUM_ROUTE).as_deref(), Some("/other"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b1"));

    // The `ferrum` route now collides with the database proxy on
    // `api.example.com/api`; `team-b` changes independently.
    assert!(
        harness.publish(&translation("/api", "/b2")).is_some(),
        "the other namespace's change still publishes"
    );
    assert_eq!(
        harness.live_path(FERRUM_ROUTE).as_deref(),
        Some("/other"),
        "the conflicting namespace keeps its last accepted route"
    );
    assert_eq!(harness.live_path(DB_PROXY).as_deref(), Some("/api"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
    harness.assert_live_namespaces_accepted();

    // The accepted overlay is the contained translation, so a later database
    // reload recomposes what was published, not the refused route.
    let slot = harness.overlay_slot.load_full();
    let overlay = slot.as_ref().as_ref().expect("overlay accepted");
    let stored = overlay
        .translation
        .proxies
        .iter()
        .find(|proxy| proxy.id == FERRUM_ROUTE)
        .and_then(|proxy| proxy.listen_path.as_deref());
    assert_eq!(stored, Some("/other"));
}

#[test]
fn a_first_publication_with_a_conflict_omits_only_that_namespace() {
    let harness = Harness::new(active_with_db_proxy());
    assert!(harness.publish(&translation("/api", "/b1")).is_some());
    assert_eq!(
        harness.live_path(FERRUM_ROUTE),
        None,
        "no Kubernetes route was ever accepted in the conflicting namespace"
    );
    assert_eq!(harness.live_path(DB_PROXY).as_deref(), Some("/api"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b1"));
    harness.assert_live_namespaces_accepted();
}

#[test]
fn a_translation_that_would_newly_break_an_accepted_namespace_is_refused() {
    // The live configuration passes, but the last accepted overlay already
    // collides with the database proxy (the database changed after it was
    // accepted). Containing the namespace cannot help, and publishing would
    // make a data plane refuse a namespace it serves today.
    let harness = Harness::new(active_with_db_proxy());
    store_accepted_k8s_overlay(
        &harness.overlay_slot,
        translation("/api", "/b1"),
        harness.managed.clone(),
        None,
    );
    let before = harness.config_arc.load_full();

    let publication = harness.publication(&translation("/api", "/b2"));
    assert!(publication.config.is_none());
    assert_eq!(
        publication.held_namespaces,
        BTreeSet::from(["ferrum".to_string(), "team-b".to_string()]),
        "refusing the whole translation holds every namespace it would change"
    );
    assert!(
        Arc::ptr_eq(&before, &harness.config_arc.load_full()),
        "nothing is published"
    );
    harness.assert_live_namespaces_accepted();
}

#[test]
fn a_namespace_a_data_plane_already_refuses_does_not_block_publication() {
    // The live `ferrum` view already fails (both routes on one host+path), so
    // keeping it does not make anything worse: the other namespace's change
    // publishes.
    let mut active = active_with_db_proxy();
    active
        .proxies
        .push(proxy(FERRUM_ROUTE, "ferrum", &["api.example.com"], "/api"));
    active.normalize_fields();
    let harness = Harness::new(active);
    store_accepted_k8s_overlay(
        &harness.overlay_slot,
        translation("/api", "/b1"),
        harness.managed.clone(),
        None,
    );

    assert!(harness.publish(&translation("/api", "/b2")).is_some());
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
}

#[test]
fn the_gate_runs_the_data_plane_host_checks_first() {
    // A data plane refuses a host it cannot parse before it compares routes.
    let harness = Harness::new(active_with_db_proxy());
    let mut bad = translation("/other", "/b1");
    bad.proxies[0].hosts = vec!["*".to_string()];
    assert!(harness.publish(&bad).is_some(), "team-b still publishes");
    assert_eq!(harness.live_path(FERRUM_ROUTE), None);
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b1"));
}

fn ferrum_route_binding() -> MeshVirtualServiceHttpRoutes {
    serde_json::from_value(json!({
        "name": "api",
        "namespace": "ferrum",
        "export_to": ["*"],
        "proxy_ids": [FERRUM_ROUTE],
    }))
    .expect("binding fixture")
}

fn live_binding_namespaces(harness: &Harness) -> Vec<String> {
    harness
        .config_arc
        .load()
        .mesh
        .as_ref()
        .map(|mesh| {
            mesh.virtual_service_http_routes
                .iter()
                .map(|binding| binding.namespace.clone())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_contained_namespace_keeps_the_mesh_binding_of_its_restored_route() {
    let harness = Harness::new(active_with_db_proxy());
    let mut first = translation("/other", "/b1");
    first.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
    first.mesh = Some(Box::new(MeshConfig {
        virtual_service_http_routes: vec![ferrum_route_binding()],
        ..MeshConfig::default()
    }));
    assert!(harness.publish(&first).is_some());
    assert_eq!(
        live_binding_namespaces(&harness),
        vec!["ferrum".to_string()]
    );

    // The route turns gateway-only (no binding, no mesh at all) AND collides
    // with the database proxy: the namespace is contained, and the restored
    // route keeps the binding it was accepted with.
    let mut second = translation("/api", "/b2");
    second.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
    assert!(harness.publish(&second).is_some());
    assert_eq!(harness.live_path(FERRUM_ROUTE).as_deref(), Some("/other"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
    assert_eq!(
        live_binding_namespaces(&harness),
        vec!["ferrum".to_string()]
    );
}

fn ferrum_route_binding_with_targets(targets: &[(&str, &str)]) -> MeshVirtualServiceHttpRoutes {
    let targets: Vec<_> = targets
        .iter()
        .map(|(namespace, name)| json!({ "namespace": namespace, "name": name }))
        .collect();
    serde_json::from_value(json!({
        "name": "api",
        "namespace": "ferrum",
        "export_to": ["*"],
        "proxy_ids": [FERRUM_ROUTE],
        "authorized_cross_namespace_targets": targets,
    }))
    .expect("binding fixture")
}

#[test]
fn a_contained_namespace_narrows_restored_binding_targets_to_current_authorization() {
    let harness = Harness::new(active_with_db_proxy());
    let mut first = translation("/other", "/b1");
    first.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
    first.mesh = Some(Box::new(MeshConfig {
        virtual_service_http_routes: vec![ferrum_route_binding_with_targets(&[
            ("team-b", "svc-keep"),
            ("team-b", "svc-revoked"),
        ])],
        ..MeshConfig::default()
    }));
    assert!(harness.publish(&first).is_some());

    // `ferrum` collides with the database proxy while `svc-revoked`'s
    // cross-namespace authorization is withdrawn. Containment restores the
    // previous route and binding, but narrows its cross-namespace targets to
    // what the current translation still authorizes.
    let mut second = translation("/api", "/b2");
    second.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
    second.mesh = Some(Box::new(MeshConfig {
        virtual_service_http_routes: vec![ferrum_route_binding_with_targets(&[(
            "team-b", "svc-keep",
        )])],
        ..MeshConfig::default()
    }));
    assert!(harness.publish(&second).is_some());
    assert_eq!(harness.live_path(FERRUM_ROUTE).as_deref(), Some("/other"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
    let live = harness.config_arc.load_full();
    let binding = live
        .mesh
        .as_ref()
        .and_then(|mesh| {
            mesh.virtual_service_http_routes
                .iter()
                .find(|binding| binding.namespace == "ferrum" && binding.name == "api")
        })
        .expect("restored ferrum binding");
    assert_eq!(
        binding.authorized_cross_namespace_targets,
        vec![MeshWaypointServiceRef {
            namespace: "team-b".to_string(),
            name: "svc-keep".to_string(),
        }]
    );
}

#[test]
fn containment_does_not_resurrect_a_single_frontend_certificate_another_namespace_withdrew() {
    let harness = Harness::new(active_with_db_proxy());
    let mut first = translation("/other", "/b1");
    first.frontend_tls_cert_path = Some("k8s://team-b/edge#tls.crt".to_string());
    first.frontend_tls_key_path = Some("k8s://team-b/edge#tls.key".to_string());
    first.frontend_tls_source_namespace = Some("team-b".to_string());
    first.frontend_tls_certificate_sources = vec![FrontendTlsCertificateSource {
        namespace: "team-b".to_string(),
        gateway: "edge".to_string(),
        listener: "https".to_string(),
        cert_path: "k8s://team-b/edge#tls.crt".to_string(),
        key_path: "k8s://team-b/edge#tls.key".to_string(),
        default_certificate: true,
        ..Default::default()
    }];
    assert!(harness.publish(&first).is_some());
    assert_eq!(
        harness
            .config_arc
            .load()
            .frontend_tls_source_namespace
            .as_deref(),
        Some("team-b")
    );

    // `team-b` withdraws its Gateway certificate while `ferrum` introduces an
    // HTTPS certificate and collides with the database proxy. Containing
    // `ferrum` strips `ferrum`'s certificate without bringing back `team-b`'s
    // withdrawn single-certificate block.
    let mut second = translation("/api", "/b2");
    second.frontend_tls_cert_path = Some("k8s://ferrum/edge#tls.crt".to_string());
    second.frontend_tls_key_path = Some("k8s://ferrum/edge#tls.key".to_string());
    second.frontend_tls_source_namespace = Some("ferrum".to_string());
    second.frontend_tls_certificate_sources = vec![FrontendTlsCertificateSource {
        namespace: "ferrum".to_string(),
        gateway: "edge".to_string(),
        listener: "https".to_string(),
        cert_path: "k8s://ferrum/edge#tls.crt".to_string(),
        key_path: "k8s://ferrum/edge#tls.key".to_string(),
        default_certificate: true,
        ..Default::default()
    }];
    assert!(harness.publish(&second).is_some());
    assert_eq!(harness.live_path(FERRUM_ROUTE).as_deref(), Some("/other"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
    let live = harness.config_arc.load_full();
    assert!(live.frontend_tls_certificate_sources.is_empty());
    assert_eq!(live.frontend_tls_cert_path, None);
    assert_eq!(live.frontend_tls_key_path, None);
    assert_eq!(live.frontend_tls_source_namespace, None);
}

/// A Gateway that no route uses yet publishes a certificate source or only a
/// mesh Service. Its status must not claim that data planes serve it.
#[test]
fn a_refused_translation_holds_a_gateway_namespace_without_routes() {
    let harness = Harness::new(active_with_db_proxy());
    store_accepted_k8s_overlay(
        &harness.overlay_slot,
        translation("/api", "/b1"),
        harness.managed.clone(),
        None,
    );
    let service = |namespace: &str| -> MeshService {
        serde_json::from_value(json!({"name": "edge", "namespace": namespace}))
            .expect("mesh Service fixture")
    };
    let mut refused = translation("/api", "/b2");
    refused.frontend_tls_certificate_sources = vec![FrontendTlsCertificateSource {
        namespace: "infra-tls".to_string(),
        gateway: "edge".to_string(),
        listener: "https".to_string(),
        cert_path: "k8s://infra-tls/edge#tls.crt".to_string(),
        key_path: "k8s://infra-tls/edge#tls.key".to_string(),
        default_certificate: true,
        ..Default::default()
    }];
    refused.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
    refused.mesh = Some(Box::new(MeshConfig {
        services: vec![service("infra-http")],
        ..MeshConfig::default()
    }));

    let publication = harness.publication(&refused);
    assert!(publication.config.is_none());
    for namespace in ["ferrum", "team-b", "infra-tls", "infra-http"] {
        assert!(
            publication.held_namespaces.contains(namespace),
            "{namespace}: {:?}",
            publication.held_namespaces
        );
    }
}

/// The view of a namespace leaves out what its VirtualServices export only to
/// other namespaces, but a ServiceWaypoint there serves by that list.
#[test]
fn a_refused_translation_holds_a_namespace_whose_exports_change() {
    let routes = |export_to: &str| MeshConfig {
        virtual_service_http_routes: vec![
            serde_json::from_value(json!({
                "name": "orders",
                "namespace": "infra",
                "export_to": [export_to],
                "proxy_ids": ["istio-vs-infra-orders-0"],
            }))
            .expect("binding fixture"),
        ],
        ..MeshConfig::default()
    };
    let cors = |export_to: &str| MeshConfig {
        virtual_service_cors_policies: vec![
            serde_json::from_value(json!({
                "name": "orders",
                "namespace": "infra",
                "host": "orders",
                "export_to": [export_to],
                "cors": {"allowed_origins": [{"exact": "https://app.example.com"}]},
            }))
            .expect("CORS policy fixture"),
        ],
        ..MeshConfig::default()
    };

    for mesh in [&routes as &dyn Fn(&str) -> MeshConfig, &cors] {
        for (export_to, held) in [("other", false), ("tenant", true)] {
            let mut active = active_with_db_proxy();
            active.mesh = Some(Box::new(mesh("other")));
            let harness = Harness::new(active);
            store_accepted_k8s_overlay(
                &harness.overlay_slot,
                translation("/api", "/b1"),
                harness.managed.clone(),
                None,
            );
            let mut refused = translation("/api", "/b2");
            refused.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
            refused.mesh = Some(Box::new(mesh(export_to)));

            let publication = harness.publication(&refused);
            assert!(publication.config.is_none());
            assert_eq!(
                publication.held_namespaces.contains("infra"),
                held,
                "exported to {export_to}: {:?}",
                publication.held_namespaces
            );
        }
    }
}

#[test]
fn unchanged_namespace_is_not_revalidated_and_active_is_merged_once() {
    let harness = Harness::new(active_with_db_proxy());
    let ferrum_cors: PluginConfig = serde_json::from_value(json!({
        "id": "istio-vs-cors-ferrum-api-0",
        "namespace": "ferrum",
        "plugin_name": "cors",
        "config": {"allowed_origins": ["https://app.example.com"]},
        "scope": "proxy",
        "proxy_id": FERRUM_ROUTE,
        "enabled": true,
    }))
    .expect("cors plugin fixture");
    let make_translation = |team_b_path: &str| {
        let mut config = translation("/other", team_b_path);
        config.proxies[0].plugins = vec![
            serde_json::from_value(json!({"plugin_config_id": "istio-vs-cors-ferrum-api-0"}))
                .expect("plugin association fixture"),
        ];
        config.plugin_configs = vec![ferrum_cors.clone()];
        config
    };

    // Initial publish validates both namespaces and composes `active` once.
    let first = make_translation("/b1");
    let (published, first_stats) = with_k8s_overlay_admission_stats(|| harness.publish(&first));
    assert!(published.is_some());
    assert_eq!(first_stats.active_merges, 1);
    assert_eq!(first_stats.namespace_view_validations, 2);

    // Changing only `team-b` composes `active` once and validates only
    // `team-b`, skipping unchanged `ferrum` and its plugins.
    let second = make_translation("/b2");
    let (published, second_stats) = with_k8s_overlay_admission_stats(|| harness.publish(&second));
    assert!(published.is_some());
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
    assert_eq!(second_stats.active_merges, 1);
    assert_eq!(second_stats.namespace_view_validations, 1);

    // Republishing an identical translation composes `active` once and skips
    // every namespace validation.
    let (published, noop_stats) = with_k8s_overlay_admission_stats(|| harness.publish(&second));
    assert!(published.is_none());
    assert_eq!(noop_stats.active_merges, 1);
    assert_eq!(noop_stats.namespace_view_validations, 0);
}

#[test]
fn a_contained_namespace_is_reported_held_until_its_routes_publish() {
    let harness = Harness::new(active_with_db_proxy());
    assert!(harness.held(&translation("/other", "/b1")).is_empty());

    // The `ferrum` route collides with the database proxy. The gate reports
    // the namespace again on a later reconcile that publishes nothing new.
    let conflicting = translation("/api", "/b2");
    assert_eq!(harness.held(&conflicting), ["ferrum"]);
    let repeated = harness.publication(&conflicting);
    assert!(repeated.config.is_none(), "nothing changed");
    assert_eq!(
        repeated.held_namespaces,
        BTreeSet::from(["ferrum".to_string()])
    );

    assert!(harness.held(&translation("/fixed", "/b2")).is_empty());
    assert_eq!(harness.live_path(FERRUM_ROUTE).as_deref(), Some("/fixed"));
}

#[test]
fn a_refused_duplicate_id_holds_only_the_namespace_it_would_change() {
    let harness = Harness::new(active_with_db_proxy());
    let accepted = translation("/other", "/b1");
    assert!(harness.publish(&accepted).is_some());

    let mut duplicated = accepted.clone();
    duplicated.proxies.push(accepted.proxies[0].clone());
    let publication = harness.publication(&duplicated);
    assert!(publication.config.is_none());
    assert_eq!(
        publication.held_namespaces,
        BTreeSet::from(["ferrum".to_string()]),
        "team-b already serves what the translation carries"
    );

    // What the other namespace changes meanwhile is published.
    let mut duplicated = translation("/new", "/b2");
    duplicated.proxies.push(duplicated.proxies[0].clone());
    assert_eq!(harness.held(&duplicated), ["ferrum"]);
    assert_eq!(harness.live_path(FERRUM_ROUTE).as_deref(), Some("/other"));
    assert_eq!(harness.live_path(TEAM_B_ROUTE).as_deref(), Some("/b2"));
    harness.assert_live_namespaces_accepted();
}

#[test]
fn only_record_timestamps_are_ignored_when_comparing_configuration() {
    let plugin = |updated_at: &str, templated: &str| -> PluginConfig {
        serde_json::from_value(json!({
            // An id the translator emits: the merge replaces such a plugin.
            "id": format!("istio-vs-mrd-{FERRUM_ROUTE}"),
            "namespace": "ferrum",
            "plugin_name": "response_mock",
            "config": {
                "rules": [{"body": {"created_at": "fixed", "updated_at": templated}}],
                "loaded_at": "fixed",
            },
            "scope": "proxy",
            "proxy_id": FERRUM_ROUTE,
            "enabled": true,
            "created_at": updated_at,
            "updated_at": updated_at,
        }))
        .expect("plugin fixture")
    };
    let with_plugin = |plugin: PluginConfig| GatewayConfig {
        plugin_configs: vec![plugin],
        ..translation("/other", "/b1")
    };
    let managed = BTreeSet::from(["ferrum".to_string(), "team-b".to_string()]);
    let config_arc = ArcSwap::from_pointee(GatewayConfig::default());
    let swap = |config: &GatewayConfig| {
        swap_merged_k8s_translation(&config_arc, config, &managed, None).is_some()
    };

    assert!(swap(&with_plugin(plugin("2026-01-01T00:00:00Z", "one"))));
    assert!(
        !swap(&with_plugin(plugin("2026-01-02T00:00:00Z", "one"))),
        "the record's own timestamps are not content"
    );
    assert!(
        swap(&with_plugin(plugin("2026-01-02T00:00:00Z", "two"))),
        "a plugin config field named `updated_at` is content"
    );
}
