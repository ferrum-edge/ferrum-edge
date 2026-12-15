//! The data plane's route checks, applied to the translated snapshot before it
//! can leave the controller (issue #8052).
//!
//! Every ConfigSync data plane checks its namespace's view of a snapshot
//! (`grpc::dp_client`: node-independent field validation, hosts, regex and
//! encoded listen paths, `validate_unique_listen_paths`,
//! `validate_stream_proxies`, ...) and refuses the WHOLE snapshot when one
//! fails: it keeps its last accepted configuration and applies no later change
//! to that namespace. The translator's own arbitration (Gateway API route
//! conflicts, VirtualService id claims) covers the shapes it models. This pass
//! is the structural guarantee for the route-table part: it runs those exact
//! checks over each namespace's translated proxies, so a translation they
//! reject is never published.
//!
//! A rejected namespace is resolved per route-owning object. Proxies no route
//! object owns (a GAMMA Service proxy, say) are kept. Owning objects (Istio
//! VirtualServices and Gateway API routes) are admitted in one conflict order
//! across all failing namespaces: oldest `creationTimestamp`, then
//! `{namespace}/{name}`, then kind. The first object whose proxies make a
//! namespace fail is refused as a whole with `invalid_resource`. The
//! translation loop (`translate_k8s_objects_collecting_skips`) then
//! retranslates without it, so the refusal is atomic, independent of object
//! order, and visible in status: `FerrumAccepted=False` on a VirtualService,
//! `Accepted=False` on a Gateway API route. A newer object never displaces an
//! older one's routes.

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

/// How many older owners a refusal message checks pairwise to name the one it
/// conflicts with.
const MAX_NAMED_CONFLICT_CHECKS: usize = 64;

/// One route-owning object and the proxies it materialized in each namespace
/// that fails the data plane's checks.
struct OwnedRoutes<'a> {
    object: &'a K8sObject,
    created: Option<UtcTimestamp>,
    proxies: BTreeMap<&'a str, Vec<&'a Proxy>>,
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

/// The proxies of one failing namespace and what the data plane needs to
/// judge them.
struct FailingNamespace<'a> {
    mesh: Option<Box<MeshConfig>>,
    unowned: Vec<&'a Proxy>,
}

/// Refuse the first route-owning object whose proxies would make a data plane
/// refuse a namespace's snapshot. See the module documentation.
///
/// Returns `Ok(())` when every namespace passes (the normal case: one
/// validator run per namespace and no further work), or when the only failures
/// come from proxies no route object owns, which no refusal here could repair;
/// those are left for the publication gate (`publish_k8s_reconcile`), which
/// keeps the namespace on its last accepted Kubernetes resources.
///
/// Owners are admitted in ONE global conflict order across every failing
/// namespace, not namespace by namespace. A public VirtualService projects its
/// L4 routes into several namespaces; judging namespaces one at a time could
/// refuse a newer route in one namespace because of a VirtualService that a
/// later pass then refuses in another, and a refused object is never
/// reconsidered.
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

    let mut failing: BTreeMap<&str, FailingNamespace<'_>> = BTreeMap::new();
    let mut owners: BTreeMap<K8sResourceKey, OwnedRoutes<'_>> = BTreeMap::new();
    let mut unresolvable: Vec<String> = Vec::new();
    let mut objects_by_key: Option<HashMap<K8sResourceKey, &K8sObject>> = None;
    for (namespace, proxies) in by_namespace {
        let mesh = namespace_mesh_routes(&acc.mesh.virtual_service_http_routes, namespace);
        if namespace_view_errors(&proxies, &mesh, &cluster_domain).is_empty() {
            continue;
        }
        let objects_by_key = objects_by_key.get_or_insert_with(|| {
            objects
                .iter()
                .map(|object| (K8sResourceKey::from_object(object), *object))
                .collect()
        });
        let mut unowned: Vec<&Proxy> = Vec::new();
        let mut owned: Vec<(&K8sObject, &Proxy)> = Vec::new();
        for proxy in proxies {
            let owner = namespaced_resource_key(&proxy.namespace, &proxy.id).and_then(|key| {
                acc.istio_virtual_service_proxy_owners
                    .get(&key)
                    .or_else(|| acc.gateway_api_route_proxy_owners.get(&key))
                    .cloned()
            });
            match owner.and_then(|owner| objects_by_key.get(&owner).copied()) {
                Some(object) => owned.push((object, proxy)),
                None => unowned.push(proxy),
            }
        }
        if !namespace_view_errors(&unowned, &mesh, &cluster_domain).is_empty() {
            unresolvable.push(namespace.to_string());
            continue;
        }
        for (object, proxy) in owned {
            owners
                .entry(K8sResourceKey::from_object(object))
                .or_insert_with(|| OwnedRoutes {
                    object,
                    created: object
                        .metadata
                        .creation_timestamp
                        .as_deref()
                        .and_then(parse_k8s_timestamp),
                    proxies: BTreeMap::new(),
                })
                .proxies
                .entry(namespace)
                .or_default()
                .push(proxy);
        }
        failing.insert(namespace, FailingNamespace { mesh, unowned });
    }

    let mut owners: Vec<OwnedRoutes<'_>> = owners.into_values().collect();
    owners.sort_by(OwnedRoutes::conflict_order);

    // Find the first owner, in conflict order, whose routes make a namespace
    // fail on top of every older owner's. Admitting them one at a time would
    // revalidate a growing table once per owner, which is cubic for many
    // routes sharing one path, so bisect the conflict order instead: the
    // unowned proxies alone pass (checked above) and every owner together
    // fails (that is why the namespace is here), so the search always ends on
    // an owner whose routes break a table its older owners keep valid.
    let failing_namespace_for = |prefix: usize| {
        failing.iter().find_map(|(namespace, view)| {
            let mut table = view.unowned.clone();
            for owner in &owners[..prefix] {
                if let Some(proxies) = owner.proxies.get(namespace) {
                    table.extend(proxies.iter().copied());
                }
            }
            (!namespace_view_errors(&table, &view.mesh, &cluster_domain).is_empty())
                .then_some(*namespace)
        })
    };
    let mut refusal: Option<K8sTranslateError> = None;
    if !owners.is_empty() {
        let (mut passing, mut failing_prefix) = (0usize, owners.len());
        while failing_prefix - passing > 1 {
            let middle = passing + (failing_prefix - passing) / 2;
            if failing_namespace_for(middle).is_some() {
                failing_prefix = middle;
            } else {
                passing = middle;
            }
        }
        if let Some(namespace) = failing_namespace_for(failing_prefix) {
            let candidate = &owners[failing_prefix - 1];
            let older = &owners[..failing_prefix - 1];
            let reason = failing.get(namespace).map_or_else(
                || "its routes conflict with older routes in that namespace".to_string(),
                |view| refusal_reason(candidate, namespace, older, view, &cluster_domain),
            );
            refusal = Some(invalid_resource(
                candidate.object,
                format!(
                    "{} routes are refused in namespace {:?}: {reason}. A data plane refuses \
                     the whole snapshot of a namespace that fails its checks, so an older \
                     resource keeps its routes",
                    candidate.object.kind, namespace
                ),
            ));
        }
    }

    for namespace in unresolvable {
        acc.push_warning_once(format!(
            "translated routes in namespace {namespace:?} that no route object owns fail the \
             data plane's checks; the controller keeps that namespace on its last accepted \
             Kubernetes configuration until they are fixed"
        ));
    }
    match refusal {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Name what `candidate` conflicts with in `namespace`, as precisely as the
/// validators allow.
fn refusal_reason(
    candidate: &OwnedRoutes<'_>,
    namespace: &str,
    older_owners: &[OwnedRoutes<'_>],
    view: &FailingNamespace<'_>,
    cluster_domain: &str,
) -> String {
    let own: &[&Proxy] = candidate
        .proxies
        .get(namespace)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let errors = |proxies: &[&Proxy]| namespace_view_errors(proxies, &view.mesh, cluster_domain);
    if let Some(first) = errors(own).into_iter().next() {
        return format!("its routes fail the data plane's checks ({first})");
    }
    let mut with_unowned: Vec<&Proxy> = view.unowned.clone();
    with_unowned.extend(own.iter().copied());
    if !errors(&with_unowned).is_empty() {
        return "its routes conflict with routes the controller generates for that namespace"
            .to_string();
    }
    // Name one older owner when a pairwise check finds it; bounded, because
    // this only improves the message.
    for older in older_owners
        .iter()
        .filter(|older| older.proxies.contains_key(namespace))
        .take(MAX_NAMED_CONFLICT_CHECKS)
    {
        let mut pair = with_unowned.clone();
        if let Some(older_proxies) = older.proxies.get(namespace) {
            pair.extend(older_proxies.iter().copied());
        }
        if !errors(&pair).is_empty() {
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

/// The errors a data plane would refuse these proxies for, judged by the data
/// plane's own snapshot checks in its order (`grpc::dp_client`): node-
/// independent field validation, hosts, listen paths and stream ports, on the
/// proxies as `normalize_fields` publishes them. Empty when it would accept
/// them.
fn namespace_view_errors(
    proxies: &[&Proxy],
    mesh: &Option<Box<MeshConfig>>,
    cluster_domain: &str,
) -> Vec<String> {
    let mut view = GatewayConfig {
        proxies: proxies.iter().map(|proxy| (*proxy).clone()).collect(),
        mesh: mesh.clone(),
        ..GatewayConfig::default()
    };
    view.normalize_fields();
    view.resolve_upstream_tls();
    let mut errors = Vec::new();
    if let Err(found) = view.validate_all_fields_without_node_local_checks() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_hosts() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_regex_listen_paths() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_listen_path_encodings() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_unique_listen_paths_with_cluster_domain(cluster_domain) {
        errors.extend(found);
    }
    if let Err(found) = view.validate_stream_proxies() {
        errors.extend(found);
    }
    errors
}
