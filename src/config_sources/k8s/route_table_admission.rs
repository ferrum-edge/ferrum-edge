//! The data plane's route-table rules, applied to the translated snapshot
//! before it can leave the controller (issue #8052).
//!
//! Every ConfigSync data plane runs `validate_unique_listen_paths` and
//! `validate_stream_proxies` on its namespace's view of a snapshot and refuses
//! the WHOLE snapshot when either fails (`grpc::dp_client`): it keeps its last
//! accepted configuration and applies no later change to that namespace. The
//! translator's own arbitration (Gateway API route conflicts, VirtualService id
//! claims) covers the shapes it models. This pass is the structural guarantee
//! for everything else: it runs those exact validators over each namespace of
//! the translated proxies, so a translation they reject is never published.
//!
//! A rejected namespace is resolved per route-owning object. Proxies no route
//! object owns (a GAMMA Service proxy, say) are kept. Owning objects (Istio
//! VirtualServices and Gateway API routes) are admitted in conflict order:
//! oldest `creationTimestamp`, then `{namespace}/{name}`, then kind. The first
//! object whose proxies make the namespace fail is refused as a whole with
//! `invalid_resource`. The translation loop
//! (`translate_k8s_objects_collecting_skips`) then retranslates without it, so
//! the refusal is atomic, independent of object order, and visible in status:
//! `FerrumAccepted=False` on a VirtualService, `Accepted=False` on a Gateway
//! API route. A newer object never displaces an older one's routes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::config::types::{GatewayConfig, Proxy};
use crate::modes::mesh::config::{MeshConfig, MeshVirtualServiceHttpRoutes};
use crate::time_compat::UtcTimestamp;

use super::gateway_api::{compare_creation_timestamps, parse_k8s_timestamp};
use super::{
    K8sAccumulator, K8sObject, K8sResourceKey, K8sTranslateError, invalid_resource,
    namespaced_resource_key,
};

/// One route-owning object and the proxies it materialized in one namespace.
struct OwnedRoutes<'a> {
    object: &'a K8sObject,
    created: Option<UtcTimestamp>,
    proxies: Vec<&'a Proxy>,
}

impl OwnedRoutes<'_> {
    fn conflict_order(&self, other: &Self) -> Ordering {
        compare_creation_timestamps(&self.created, &other.created)
            .then_with(|| {
                (&self.object.metadata.namespace, &self.object.metadata.name).cmp(&(
                    &other.object.metadata.namespace,
                    &other.object.metadata.name,
                ))
            })
            .then_with(|| self.object.kind.cmp(&other.object.kind))
    }

    fn describe(&self) -> String {
        format!(
            "{} {:?}/{:?}",
            self.object.kind, self.object.metadata.namespace, self.object.metadata.name
        )
    }
}

/// Refuse the first route-owning object whose proxies would make a data plane
/// refuse its namespace's snapshot. See the module documentation.
///
/// Returns `Ok(())` when every namespace passes (the normal case: one
/// validator run per namespace and no further work), or when the only failures
/// come from proxies no route object owns, which no refusal here could repair;
/// those are left for the publication gate (`publish_k8s_reconcile`), which
/// keeps the namespace on its last accepted Kubernetes resources.
pub(super) fn refuse_data_plane_rejected_route_owners(
    acc: &mut K8sAccumulator,
    objects: &[&K8sObject],
) -> Result<(), K8sTranslateError> {
    let cluster_domain = acc.options.cluster_domain.clone();
    let mut by_namespace: BTreeMap<&str, Vec<&Proxy>> = BTreeMap::new();
    for proxy in &acc.config.proxies {
        by_namespace
            .entry(proxy.namespace.as_str())
            .or_default()
            .push(proxy);
    }

    let mut objects_by_key: Option<HashMap<K8sResourceKey, &K8sObject>> = None;
    let mut unresolvable: Vec<String> = Vec::new();
    let mut refusal: Option<K8sTranslateError> = None;
    for (namespace, proxies) in by_namespace {
        let mesh = namespace_mesh_routes(&acc.mesh.virtual_service_http_routes, namespace);
        let accepts = |proxies: &[&Proxy]| namespace_view_accepted(proxies, &mesh, &cluster_domain);
        if accepts(&proxies) {
            continue;
        }

        let objects_by_key = objects_by_key.get_or_insert_with(|| {
            objects
                .iter()
                .map(|object| (K8sResourceKey::from_object(object), *object))
                .collect()
        });
        let mut unowned: Vec<&Proxy> = Vec::new();
        let mut owned: BTreeMap<K8sResourceKey, OwnedRoutes<'_>> = BTreeMap::new();
        for proxy in proxies {
            let owner = namespaced_resource_key(&proxy.namespace, &proxy.id).and_then(|key| {
                acc.istio_virtual_service_proxy_owners
                    .get(&key)
                    .or_else(|| acc.gateway_api_route_proxy_owners.get(&key))
                    .cloned()
            });
            let Some(object) = owner.and_then(|owner| objects_by_key.get(&owner).copied()) else {
                unowned.push(proxy);
                continue;
            };
            owned
                .entry(K8sResourceKey::from_object(object))
                .or_insert_with(|| OwnedRoutes {
                    object,
                    created: object
                        .metadata
                        .creation_timestamp
                        .as_deref()
                        .and_then(parse_k8s_timestamp),
                    proxies: Vec::new(),
                })
                .proxies
                .push(proxy);
        }
        if !accepts(&unowned) {
            unresolvable.push(namespace.to_string());
            continue;
        }

        let mut owners: Vec<OwnedRoutes<'_>> = owned.into_values().collect();
        owners.sort_by(OwnedRoutes::conflict_order);
        let mut admitted: Vec<&OwnedRoutes<'_>> = Vec::new();
        let mut kept: Vec<&Proxy> = unowned.clone();
        for candidate in &owners {
            let mut trial = kept.clone();
            trial.extend(candidate.proxies.iter().copied());
            if accepts(&trial) {
                kept = trial;
                admitted.push(candidate);
                continue;
            }
            let reason = refusal_reason(candidate, &admitted, &unowned, &accepts);
            refusal = Some(invalid_resource(
                candidate.object,
                format!(
                    "{} routes are refused in namespace {:?}: {reason}. A data plane refuses \
                     the whole snapshot of a namespace holding both (an overlapping host on \
                     the same listen path and port, or stream proxies that cannot share one \
                     listen port), so the older resource keeps its routes",
                    candidate.object.kind, namespace
                ),
            ));
            break;
        }
        if refusal.is_some() {
            break;
        }
    }

    for namespace in unresolvable {
        acc.push_warning_once(format!(
            "translated routes in namespace {namespace:?} that no route object owns conflict \
             with each other on the data plane; the controller keeps that namespace on its last \
             accepted Kubernetes configuration until the conflict is removed"
        ));
    }
    match refusal {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Name what `candidate` conflicts with, as precisely as the validators allow.
fn refusal_reason(
    candidate: &OwnedRoutes<'_>,
    admitted: &[&OwnedRoutes<'_>],
    unowned: &[&Proxy],
    accepts: &impl Fn(&[&Proxy]) -> bool,
) -> String {
    if !accepts(&candidate.proxies) {
        return "its own routes conflict with each other".to_string();
    }
    let mut with_unowned: Vec<&Proxy> = unowned.to_vec();
    with_unowned.extend(candidate.proxies.iter().copied());
    if !accepts(&with_unowned) {
        return "its routes conflict with routes the controller generates for that namespace"
            .to_string();
    }
    for older in admitted {
        let mut pair = with_unowned.clone();
        pair.extend(older.proxies.iter().copied());
        if !accepts(&pair) {
            return format!("its routes conflict with the older {}", older.describe());
        }
    }
    "its routes conflict with older routes in that namespace".to_string()
}

/// The mesh block a namespace view needs for the listen-path validator's
/// producer-GAMMA / namespace-private VirtualService exemption, which reads
/// `virtual_service_http_routes` and nothing else the translator produces.
fn namespace_mesh_routes(
    routes: &[MeshVirtualServiceHttpRoutes],
    namespace: &str,
) -> Option<Box<MeshConfig>> {
    let routes: Vec<MeshVirtualServiceHttpRoutes> = routes
        .iter()
        .filter(|binding| binding.namespace == namespace)
        .cloned()
        .collect();
    if routes.is_empty() {
        return None;
    }
    Some(Box::new(MeshConfig {
        virtual_service_http_routes: routes,
        ..MeshConfig::default()
    }))
}

/// Whether a data plane would accept these proxies' route tables, judged by the
/// data plane's own validators on the proxies as `normalize_fields` publishes
/// them.
fn namespace_view_accepted(
    proxies: &[&Proxy],
    mesh: &Option<Box<MeshConfig>>,
    cluster_domain: &str,
) -> bool {
    let mut view = GatewayConfig {
        proxies: proxies.iter().map(|proxy| (*proxy).clone()).collect(),
        mesh: mesh.clone(),
        ..GatewayConfig::default()
    };
    view.normalize_fields();
    view.validate_unique_listen_paths_with_cluster_domain(cluster_domain)
        .is_ok()
        && view.validate_stream_proxies().is_ok()
}
