//! The data plane's mesh checks, applied to the translated mesh objects before
//! they can leave the controller.
//!
//! A mesh data plane validates its slice as one unit (`MeshConfig::validate`,
//! then plugin construction) and refuses the WHOLE slice when anything in it
//! fails: it keeps its last accepted configuration, or fails to start. An
//! object the translator accepted but a data plane refuses therefore stops
//! every other object from reaching every data plane that can see it. This
//! pass is the structural guarantee against that: it runs those exact checks
//! over each translated object and refuses the object that fails them, so a
//! failure stays with its owner and is reported in that object's status
//! (`FerrumAccepted=False`). A refused security resource is still published as
//! its fail-closed marker (`carry_refused_security_resources`).
//!
//! Every object is checked once per pass and every refusal is returned
//! together, so the translation loop retranslates once however many objects
//! are refused ([`super::refusals`]).

use std::collections::{BTreeSet, HashMap};

use crate::config::db_backend::NamespacedResourceId;
use crate::config::types::validate_resource_id;
use crate::modes::mesh::config::{MeshObjectRef, validate_mesh_object};

use super::refusals::ObjectRefusal;
use super::{K8sAccumulator, K8sObject, K8sResourceKey, K8sTranslateError};

/// Refusals of one pass, at most one per object.
struct Refusals<'a> {
    istio_root_namespace: &'a str,
    seen: BTreeSet<(&'static str, String, String)>,
    refused: Vec<K8sTranslateError>,
}

impl<'a> Refusals<'a> {
    fn new(istio_root_namespace: &'a str) -> Self {
        Self {
            istio_root_namespace,
            seen: BTreeSet::new(),
            refused: Vec::new(),
        }
    }

    fn check(
        &mut self,
        kind: &'static str,
        namespace: &str,
        name: &str,
        object: MeshObjectRef<'_>,
    ) {
        let errors = validate_mesh_object(object, self.istio_root_namespace);
        if let Some(message) = summarize(&errors) {
            self.refuse(kind, namespace, name, message);
        }
    }

    fn refuse(&mut self, kind: &'static str, namespace: &str, name: &str, message: String) {
        if self
            .seen
            .insert((kind, namespace.to_string(), name.to_string()))
        {
            self.refused.push(K8sTranslateError::InvalidResource {
                kind: kind.to_string(),
                namespace: namespace.to_string(),
                name: name.to_string(),
                message,
            });
        }
    }

    /// The refusals by exact object. The translated mesh objects do not carry
    /// their API version, so it comes from `objects`, the ones this pass
    /// translated.
    fn into_object_refusals(self, objects: &[&K8sObject]) -> Vec<ObjectRefusal> {
        if self.refused.is_empty() {
            return Vec::new();
        }
        let mut by_identity: HashMap<(&str, &str, &str), &K8sObject> = HashMap::new();
        for object in objects {
            by_identity
                .entry((
                    object.kind.as_str(),
                    object.metadata.namespace.as_str(),
                    object.metadata.name.as_str(),
                ))
                .or_insert(object);
        }
        self.refused
            .into_iter()
            .map(|error| {
                let (kind, namespace, name) = match &error {
                    K8sTranslateError::InvalidResource {
                        kind,
                        namespace,
                        name,
                        ..
                    } => (kind.as_str(), namespace.as_str(), name.as_str()),
                    K8sTranslateError::Unsupported(resource) => (
                        resource.kind.as_str(),
                        resource.namespace.as_str(),
                        resource.name.as_str(),
                    ),
                };
                let object = by_identity.get(&(kind, namespace, name)).map_or_else(
                    // Matches every API version, so the refusal is never lost.
                    || K8sResourceKey {
                        api_version: String::new(),
                        kind: kind.to_string(),
                        namespace: namespace.to_string(),
                        name: name.to_string(),
                    },
                    |object| K8sResourceKey::from_object(object),
                );
                ObjectRefusal { object, error }
            })
            .collect()
    }
}

/// The first error, plus how many more there are, or `None` without errors.
fn summarize(errors: &[String]) -> Option<String> {
    let first = errors.first()?;
    let more = errors.len() - 1;
    Some(if more == 0 {
        first.clone()
    } else {
        format!("{first} (and {more} more)")
    })
}

/// Refuse every Istio object whose translation a mesh data plane would refuse.
///
/// Runs right after the per-object translation, before route arbitration, so
/// an object refused here never displaces a healthy sibling first.
/// ServiceEntries wait for [`refuse_data_plane_rejected_service_entries`],
/// because their endpoints are not final yet.
pub(super) fn refuse_data_plane_rejected_istio_objects(
    acc: &mut K8sAccumulator,
    objects: &[&K8sObject],
) -> Vec<ObjectRefusal> {
    // Data planes validate normalized values. `K8sAccumulator::finish`
    // normalizes the published mesh the same way; normalization is idempotent.
    acc.mesh.normalize();

    let mesh = &acc.mesh;
    let mut refusals = Refusals::new(&mesh.istio_root_namespace);

    for policy in &mesh.mesh_policies {
        refusals.check(
            "AuthorizationPolicy",
            &policy.namespace,
            &policy.name,
            MeshObjectRef::Policy(policy),
        );
    }
    for policy in &mesh.peer_authentications {
        refusals.check(
            "PeerAuthentication",
            &policy.namespace,
            &policy.name,
            MeshObjectRef::PeerAuthentication(policy),
        );
    }
    for policy in &mesh.request_authentications {
        refusals.check(
            "RequestAuthentication",
            &policy.namespace,
            &policy.name,
            MeshObjectRef::RequestAuthentication(policy),
        );
        // The rules become a `jwks_auth` instance on the data plane, whose
        // construction checks more than the mesh model does (inline key sets,
        // key URLs, header names, provider bounds).
        if let Err(message) = crate::modes::mesh::validate_request_authentication_providers(policy)
        {
            refusals.refuse(
                "RequestAuthentication",
                &policy.namespace,
                &policy.name,
                message,
            );
        }
    }
    for telemetry in &mesh.telemetry_resources {
        refusals.check(
            "Telemetry",
            &telemetry.namespace,
            &telemetry.name,
            MeshObjectRef::Telemetry(telemetry),
        );
    }
    for rule in &mesh.destination_rules {
        refusals.check(
            "DestinationRule",
            &rule.namespace,
            &rule.name,
            MeshObjectRef::DestinationRule(rule),
        );
    }
    for config in &mesh.proxy_configs {
        refusals.check(
            "ProxyConfig",
            &config.namespace,
            &config.name,
            MeshObjectRef::ProxyConfig(config),
        );
    }
    for sidecar in &mesh.sidecars {
        refusals.check(
            "Sidecar",
            &sidecar.namespace,
            &sidecar.name,
            MeshObjectRef::Sidecar(sidecar),
        );
    }
    for policy in &mesh.virtual_service_cors_policies {
        refusals.check(
            "VirtualService",
            &policy.namespace,
            &policy.name,
            MeshObjectRef::VirtualServiceCorsPolicy(policy),
        );
    }
    // GAMMA routes join this list later, under a Service-derived name.
    for routes in &mesh.virtual_service_http_routes {
        refusals.check(
            "VirtualService",
            &routes.namespace,
            &routes.name,
            MeshObjectRef::VirtualServiceHttpRoutes(routes),
        );
    }
    // Only WorkloadEntries have published workloads so far, one each.
    for (workload, source) in mesh.workloads.iter().zip(&acc.workload_entry_sources) {
        refusals.check(
            "WorkloadEntry",
            &source.namespace,
            &source.name,
            MeshObjectRef::Workload(workload),
        );
    }

    refuse_rejected_virtual_service_routes(acc, &mut refusals);

    refusals.into_object_refusals(objects)
}

/// Refuse every VirtualService whose route records a data plane would refuse.
///
/// The proxies, upstreams and route plugins a VirtualService produced travel
/// to the data planes as they are. Their ids embed the VirtualService name,
/// and one id over the resource id limit, or one route plugin that cannot be
/// constructed, refuses everything delivered with it.
fn refuse_rejected_virtual_service_routes(acc: &K8sAccumulator, refusals: &mut Refusals<'_>) {
    fn owner<'a>(
        owners: &'a HashMap<NamespacedResourceId, K8sResourceKey>,
        namespace: &str,
        id: &str,
    ) -> Option<&'a K8sResourceKey> {
        owners.get(&NamespacedResourceId::new(namespace, id))
    }
    let proxy_owners = &acc.istio_virtual_service_proxy_owners;
    let mut check = |owner: Option<&K8sResourceKey>, result: Result<(), String>| {
        if let (Some(owner), Err(message)) = (owner, result) {
            refusals.refuse(
                "VirtualService",
                &owner.namespace,
                &owner.name,
                format!("the routes derived from this VirtualService are not valid: {message}"),
            );
        }
    };

    for proxy in &acc.config.proxies {
        check(
            owner(proxy_owners, &proxy.namespace, &proxy.id),
            validate_resource_id(&proxy.id),
        );
    }
    for upstream in &acc.config.upstreams {
        check(
            owner(
                &acc.istio_virtual_service_upstream_owners,
                &upstream.namespace,
                &upstream.id,
            ),
            validate_resource_id(&upstream.id),
        );
    }
    for plugin in &acc.config.plugin_configs {
        let Some(owner) = plugin
            .proxy_id
            .as_deref()
            .and_then(|proxy_id| owner(proxy_owners, &plugin.namespace, proxy_id))
        else {
            continue;
        };
        check(
            Some(owner),
            validate_resource_id(&plugin.id).and_then(|()| {
                crate::modes::mesh::validate_translated_route_plugin(
                    &plugin.plugin_name,
                    &plugin.config,
                )
            }),
        );
    }
}

/// Refuse every ServiceEntry a mesh data plane would refuse, once
/// `workloadSelector` resolution has made its endpoints final.
pub(super) fn refuse_data_plane_rejected_service_entries(
    acc: &mut K8sAccumulator,
    objects: &[&K8sObject],
) -> Vec<ObjectRefusal> {
    acc.mesh.normalize();

    let mesh = &acc.mesh;
    let mut refusals = Refusals::new(&mesh.istio_root_namespace);
    for entry in &mesh.service_entries {
        refusals.check(
            "ServiceEntry",
            &entry.namespace,
            &entry.name,
            MeshObjectRef::ServiceEntry(entry),
        );
    }
    refusals.into_object_refusals(objects)
}

/// Withhold every Service and Pod workload a mesh data plane would refuse.
///
/// These are derived from Kubernetes objects that carry no Ferrum status, so
/// the one that fails is left out of the published mesh with a warning.
pub(super) fn withhold_data_plane_rejected_workload_inventory(acc: &mut K8sAccumulator) {
    let root_namespace = acc.mesh.istio_root_namespace.clone();
    let mut warnings = Vec::new();

    acc.mesh.services.retain(|service| {
        let errors = validate_mesh_object(MeshObjectRef::Service(service), &root_namespace);
        let Some(message) = summarize(&errors) else {
            return true;
        };
        warnings.push(format!(
            "Service {:?}/{:?} is not published to the mesh because data planes would refuse \
             it: {message}",
            service.namespace, service.name
        ));
        false
    });

    // WorkloadEntries come first and were checked on their own.
    let mut index = 0usize;
    let workload_entries = acc.workload_entry_sources.len();
    acc.mesh.workloads.retain(|workload| {
        let from_workload_entry = index < workload_entries;
        index += 1;
        if from_workload_entry {
            return true;
        }
        let errors = validate_mesh_object(MeshObjectRef::Workload(workload), &root_namespace);
        let Some(message) = summarize(&errors) else {
            return true;
        };
        warnings.push(format!(
            "a workload of {:?} in namespace {:?} is not published to the mesh because data \
             planes would refuse it: {message}",
            workload.service_name, workload.namespace
        ));
        false
    });

    for warning in warnings {
        acc.push_warning_once(warning);
    }
}
