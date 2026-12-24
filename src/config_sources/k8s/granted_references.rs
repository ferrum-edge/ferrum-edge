//! Cross-namespace references a translation admitted under a Gateway API
//! `ReferenceGrant`, and where each one landed in the generated configuration.
//!
//! Translation checks every reference again, so a withdrawn grant takes effect
//! on the next reconcile. A namespace the publication gate contains
//! (`k8s_controller::reconciler`) is the exception: it keeps the resources of
//! its last accepted translation. This record lets the gate check the grants
//! behind those restored resources against the current ones, and withdraw
//! exactly the references no grant permits any more.
//!
//! What a withdrawal leaves behind matches what translation produces for a
//! reference without a grant, inside the resources that are kept: the address
//! becomes the unresolvable no-backend placeholder, and an HTTP or gRPC request
//! left without a backend is answered with the `ReferenceGrant` 500. The proxy
//! and its route-table slot stay, so its traffic never falls through to another
//! route.
//!
//! The record also holds what [`super::admitted_routes`] needs to do the same
//! for a route its Gateway no longer admits, and the VirtualServices whose routes
//! serve in each namespace, for their status.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};
use tracing::warn;

use super::admitted_routes::{AdmittedRoutes, withdraw_unadmitted_routes};
use super::backend_ref::BackendKind;
use super::gateway_api::gamma::is_gamma_route_proxy_id;
use super::gateway_api::{self, ZERO_WEIGHT_BACKEND_HOST, ZERO_WEIGHT_BACKEND_PORT};
use super::{
    GatewayApiListenerKey, K8sAccumulator, K8sObject, K8sResourceKey,
    attach_route_plugins_to_proxy, k8s_api_group, mesh_route_dispatch_plugin_from_rules,
    namespaced_resource_key,
};
use crate::config::types::{GatewayConfig, MAX_PLUGIN_CONFIG_SIZE, PluginConfig, UpstreamTarget};
use crate::modes::mesh::config::is_virtual_service_http_route_proxy_id;
use crate::modes::mesh::slice::VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX;
use crate::startup::sanitize_startup_scalar;
use crate::udp_amplification::DEFAULT_UDP_AMPLIFICATION_FACTOR;

const GATEWAY_API_GROUP: &str = "gateway.networking.k8s.io";
pub(super) const DISPATCH_PLUGIN_NAME: &str = "mesh_route_dispatch";

/// One `from` / `to` pair a `ReferenceGrant` permits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ReferenceGrantPermission {
    pub(super) from_namespace: String,
    pub(super) from_group: String,
    pub(super) from_kind: String,
    pub(super) to_namespace: String,
    pub(super) to_group: String,
    pub(super) to_kind: String,
    pub(super) to_name: Option<String>,
}

impl ReferenceGrantPermission {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn permits(
        &self,
        from_namespace: &str,
        from_group: &str,
        from_kind: &str,
        to_namespace: &str,
        to_group: &str,
        to_kind: &str,
        to_name: Option<&str>,
    ) -> bool {
        self.from_namespace == from_namespace
            && self.from_group == from_group
            && self.from_kind == from_kind
            && self.to_namespace == to_namespace
            && self.to_group == to_group
            && self.to_kind == to_kind
            && self
                .to_name
                .as_deref()
                .is_none_or(|name| Some(name) == to_name)
    }
}

/// One cross-namespace reference that needed a grant and had one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct GrantedReference {
    pub(super) from_namespace: String,
    pub(super) from_group: String,
    pub(super) from_kind: String,
    pub(super) to_namespace: String,
    pub(super) to_group: String,
    pub(super) to_kind: String,
    pub(super) to_name: String,
}

/// The field of a generated resource that exists because of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GrantedReferenceSite {
    /// One address of a route upstream.
    UpstreamTarget {
        upstream_id: String,
        host: String,
        port: u16,
    },
    /// The direct default backend of a route proxy.
    ProxyBackend {
        proxy_id: String,
        host: String,
        port: u16,
    },
    /// The direct destination of one `mesh_route_dispatch` rule of a proxy.
    DispatchRule {
        proxy_id: String,
        rule_index: usize,
        host: String,
        port: u16,
    },
    /// The amplification limit a policy in another namespace gave a UDP proxy.
    UdpAmplification { proxy_id: String },
    /// The certificates of one TLS listener. A listener whose certificate
    /// references do not all resolve is not served, so one revoked reference
    /// withdraws the whole set.
    ListenerCertificates { gateway: String, listener: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrantedReferenceUse {
    /// Namespace of the generated resource.
    namespace: String,
    site: GrantedReferenceSite,
    /// The references that led here. One address can come from more than one
    /// (two imported Services sharing an endpoint), and it stays authorized
    /// while a grant permits any of them.
    references: Vec<GrantedReference>,
}

/// The VirtualServices whose routes serve in each namespace: their own for HTTP and
/// mesh routes, and that of a named gateway for the L4 routes it serves.
pub type VirtualServicesByNamespace = BTreeMap<String, BTreeSet<K8sResourceKey>>;

/// The grants of one translation, and every place in its configuration that
/// depends on one. Likewise for what Gateway listeners admit.
#[derive(Debug, Clone, Default)]
pub struct K8sGrantedReferences {
    grants: HashSet<ReferenceGrantPermission>,
    uses: Vec<GrantedReferenceUse>,
    routes: AdmittedRoutes,
    virtual_services: VirtualServicesByNamespace,
}

impl K8sGrantedReferences {
    pub(crate) fn virtual_services(&self) -> &VirtualServicesByNamespace {
        &self.virtual_services
    }

    /// The part of [`Self::virtual_services`] for `namespaces`.
    pub(crate) fn virtual_services_in(
        &self,
        namespaces: &BTreeSet<String>,
    ) -> VirtualServicesByNamespace {
        namespaces
            .iter()
            .filter_map(|namespace| self.virtual_services.get_key_value(namespace))
            .map(|(namespace, names)| (namespace.clone(), names.clone()))
            .collect()
    }

    fn permits(&self, reference: &GrantedReference) -> bool {
        self.grants.iter().any(|grant| {
            grant.permits(
                &reference.from_namespace,
                &reference.from_group,
                &reference.from_kind,
                &reference.to_namespace,
                &reference.to_group,
                &reference.to_kind,
                Some(&reference.to_name),
            )
        })
    }
}

/// `(kind, namespace, name)` of a route object. Dispatch rules name their
/// source route without its API version.
pub(super) type RouteIdentity = (String, String, String);
/// Lowercase host and port, as normalization leaves them.
type BackendAddress = (String, u16);
type GrantedBackends = HashMap<RouteIdentity, HashMap<BackendAddress, Vec<GrantedReference>>>;

pub(super) fn route_identity(route: &K8sResourceKey) -> RouteIdentity {
    (
        route.kind.clone(),
        route.namespace.clone(),
        route.name.clone(),
    )
}

fn backend_address(host: &str, port: u16) -> BackendAddress {
    (host.to_ascii_lowercase(), port)
}

/// What a translation records while it resolves references.
#[derive(Debug, Default)]
pub(super) struct GrantedReferenceRecorder {
    /// Addresses each route reaches through a granted reference. Located once
    /// every proxy, upstream and dispatch rule has its final place.
    backends: GrantedBackends,
    /// Uses whose place is known when the reference resolves.
    located: Vec<GrantedReferenceUse>,
}

impl GrantedReferenceRecorder {
    /// Record a listener certificate whose Secret is in another namespace than
    /// the Gateway or ListenerSet that references it. `namespace` and `gateway`
    /// are the identity of the generated certificate source.
    pub(super) fn record_listener_certificate(
        &mut self,
        listener: &GatewayApiListenerKey,
        namespace: &str,
        gateway: &str,
        cert_path: &str,
    ) {
        let Some((secret_namespace, secret_name)) = secret_of_certificate_path(cert_path) else {
            return;
        };
        if secret_namespace == listener.namespace {
            return;
        }
        self.located.push(GrantedReferenceUse {
            namespace: namespace.to_string(),
            site: GrantedReferenceSite::ListenerCertificates {
                gateway: gateway.to_string(),
                listener: listener.listener.clone(),
            },
            references: vec![GrantedReference {
                from_namespace: listener.namespace.clone(),
                from_group: GATEWAY_API_GROUP.to_string(),
                from_kind: listener.parent_kind.as_str().to_string(),
                to_namespace: secret_namespace.to_string(),
                to_group: String::new(),
                to_kind: "Secret".to_string(),
                to_name: secret_name.to_string(),
            }],
        });
    }

    /// Record the policies in other namespaces that decided the amplification
    /// limit of one UDP proxy. Each is its own use: the limit depends on all
    /// of them.
    pub(super) fn record_udp_amplification(
        &mut self,
        namespace: &str,
        proxy_id: &str,
        references: Vec<GrantedReference>,
    ) {
        self.located
            .extend(references.into_iter().map(|reference| GrantedReferenceUse {
                namespace: namespace.to_string(),
                site: GrantedReferenceSite::UdpAmplification {
                    proxy_id: proxy_id.to_string(),
                },
                references: vec![reference],
            }));
    }
}

/// `(namespace, name)` of the Secret in a `k8s://<namespace>/<name>#tls.crt…`
/// certificate path.
fn secret_of_certificate_path(cert_path: &str) -> Option<(&str, &str)> {
    let (secret, _) = cert_path.strip_prefix("k8s://")?.split_once('#')?;
    secret.split_once('/')
}

impl K8sAccumulator {
    /// Record the addresses `route` reaches through a backend reference that
    /// was just admitted. A same-namespace backend needs no grant and is not
    /// recorded.
    pub(super) fn record_granted_backends<'a>(
        &mut self,
        route: &K8sObject,
        backend_kind: BackendKind,
        backend_namespace: &str,
        backend_name: &str,
        addresses: impl IntoIterator<Item = (&'a str, u16)>,
    ) {
        if backend_namespace == route.metadata.namespace {
            return;
        }
        let reference = GrantedReference {
            from_namespace: route.metadata.namespace.clone(),
            from_group: k8s_api_group(&route.api_version).to_string(),
            from_kind: route.kind.clone(),
            to_namespace: backend_namespace.to_string(),
            to_group: backend_kind.group().to_string(),
            to_kind: backend_kind.kind().to_string(),
            to_name: backend_name.to_string(),
        };
        let granted = self
            .granted_references
            .backends
            .entry(route_identity(&K8sResourceKey::from_object(route)))
            .or_default();
        for (host, port) in addresses {
            let references = granted.entry(backend_address(host, port)).or_default();
            if !references.contains(&reference) {
                references.push(reference.clone());
            }
        }
    }

    /// The grants of this translation and where each granted reference landed,
    /// and what its Gateway listeners admit and the routes served by that.
    ///
    /// Service-parent (GAMMA) route proxies are left out. Their mesh binding
    /// lists the targets they may reach in other namespaces, and the gate
    /// narrows that list itself. A route attached to a Gateway as well needs no
    /// grant for the requests it steers from its own namespace.
    ///
    /// Call once every dispatch rule has its final position, and before the
    /// rules lose the metadata that names their source route.
    pub(super) fn take_granted_references(&mut self) -> K8sGrantedReferences {
        let GrantedReferenceRecorder {
            backends,
            located: mut uses,
        } = std::mem::take(&mut self.granted_references);
        if !backends.is_empty() {
            self.locate_granted_upstream_targets(&backends, &mut uses);
            self.locate_granted_proxy_backends(&backends, &mut uses);
            self.locate_granted_dispatch_rules(&backends, &mut uses);
        }
        let mut virtual_services = VirtualServicesByNamespace::new();
        for (proxy, owner) in &self.istio_virtual_service_proxy_owners {
            virtual_services
                .entry(proxy.namespace.clone())
                .or_default()
                .insert(owner.clone());
        }
        K8sGrantedReferences {
            grants: std::mem::take(&mut self.reference_grants),
            uses,
            routes: self.take_admitted_routes(),
            virtual_services,
        }
    }

    fn locate_granted_upstream_targets(
        &self,
        backends: &GrantedBackends,
        uses: &mut Vec<GrantedReferenceUse>,
    ) {
        for upstream in &self.config.upstreams {
            let Some(key) = namespaced_resource_key(&upstream.namespace, &upstream.id) else {
                continue;
            };
            let virtual_service_owner = || {
                upstream
                    .id
                    .starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX)
                    .then(|| self.istio_virtual_service_upstream_owners.get(&key))
                    .flatten()
            };
            let Some(granted) = self
                .gateway_api_route_upstream_owners
                .get(&key)
                .or_else(virtual_service_owner)
                .and_then(|owner| backends.get(&route_identity(owner)))
            else {
                continue;
            };
            for target in &upstream.targets {
                if let Some(references) = granted.get(&backend_address(&target.host, target.port)) {
                    uses.push(GrantedReferenceUse {
                        namespace: upstream.namespace.clone(),
                        site: GrantedReferenceSite::UpstreamTarget {
                            upstream_id: upstream.id.clone(),
                            host: target.host.clone(),
                            port: target.port,
                        },
                        references: references.clone(),
                    });
                }
            }
        }
    }

    fn locate_granted_proxy_backends(
        &self,
        backends: &GrantedBackends,
        uses: &mut Vec<GrantedReferenceUse>,
    ) {
        for proxy in &self.config.proxies {
            // An upstream-backed default is recorded on the upstream.
            if proxy.upstream_id.is_some() || is_gamma_route_proxy_id(&proxy.id) {
                continue;
            }
            let Some(key) = namespaced_resource_key(&proxy.namespace, &proxy.id) else {
                continue;
            };
            let virtual_service_owner = || {
                is_virtual_service_http_route_proxy_id(&proxy.id)
                    .then(|| self.istio_virtual_service_proxy_owners.get(&key))
                    .flatten()
            };
            let Some(references) = self
                .gateway_api_route_proxy_default_owners
                .get(&key)
                .or_else(|| self.gateway_api_route_proxy_owners.get(&key))
                .or_else(virtual_service_owner)
                .and_then(|owner| backends.get(&route_identity(owner)))
                .and_then(|granted| {
                    granted.get(&backend_address(&proxy.backend_host, proxy.backend_port))
                })
            else {
                continue;
            };
            uses.push(GrantedReferenceUse {
                namespace: proxy.namespace.clone(),
                site: GrantedReferenceSite::ProxyBackend {
                    proxy_id: proxy.id.clone(),
                    host: proxy.backend_host.clone(),
                    port: proxy.backend_port,
                },
                references: references.clone(),
            });
        }
    }

    fn locate_granted_dispatch_rules(
        &self,
        backends: &GrantedBackends,
        uses: &mut Vec<GrantedReferenceUse>,
    ) {
        for plugin in &self.config.plugin_configs {
            if plugin.plugin_name != DISPATCH_PLUGIN_NAME {
                continue;
            }
            let Some(proxy_id) = plugin.proxy_id.as_deref() else {
                continue;
            };
            if is_gamma_route_proxy_id(proxy_id) {
                continue;
            }
            let Some(key) = namespaced_resource_key(&plugin.namespace, proxy_id) else {
                continue;
            };
            // Same-kind routes share one proxy, so a rule names its own route.
            let route_kind = self.gateway_api_route_proxy_kinds.get(&key);
            let virtual_service = is_virtual_service_http_route_proxy_id(proxy_id)
                .then(|| self.istio_virtual_service_proxy_owners.get(&key))
                .flatten();
            let rules = plugin.config.get("rules").and_then(Value::as_array);
            for (rule_index, rule) in rules.into_iter().flatten().enumerate() {
                let Some((host, port)) = direct_destination(rule) else {
                    continue;
                };
                let source_route = route_kind
                    .zip(gateway_api::dispatch_rule_source_route(rule))
                    .map(|(kind, (namespace, name))| {
                        (kind.clone(), namespace.to_string(), name.to_string())
                    });
                let Some(references) = source_route
                    .or_else(|| virtual_service.map(route_identity))
                    .and_then(|route| backends.get(&route))
                    .and_then(|granted| granted.get(&backend_address(host, port)))
                else {
                    continue;
                };
                uses.push(GrantedReferenceUse {
                    namespace: plugin.namespace.clone(),
                    site: GrantedReferenceSite::DispatchRule {
                        proxy_id: proxy_id.to_string(),
                        rule_index,
                        host: host.to_string(),
                        port,
                    },
                    references: references.clone(),
                });
            }
        }
    }
}

/// The direct backend a dispatch rule sends its requests to, if it has one.
fn direct_destination(rule: &Value) -> Option<(&str, u16)> {
    let destination = rule.get("destination")?;
    let host = destination.get("backend_host")?.as_str()?;
    let port = destination.get("backend_port")?.as_u64()?;
    Some((host, u16::try_from(port).ok()?))
}

/// What the publication gate does with the resources of one namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Containment {
    /// They come from the new translation.
    Published,
    /// They were restored from the last accepted overlay. Whatever lost its
    /// permission since is withdrawn from them.
    Held,
    /// They were restored and are kept exactly as they were accepted, because
    /// a data plane would refuse the namespace with the withdrawals.
    HeldUnedited,
}

/// Withdraw, from the resources `contained` restored for the held namespaces,
/// every reference that `current`'s grants no longer permit, and every route
/// that `current`'s Gateway listeners no longer admit.
///
/// Returns the record that describes `contained`: the current grants and
/// listeners, the uses, routes and VirtualServices of the namespaces that are
/// published, and the restored ones that stay. It is stored beside the contained
/// translation, so a namespace held again is checked again. A withdrawn reference
/// or route has no entry left and does not come back before its namespace is
/// published from a new translation.
pub(crate) fn withdraw_unpermitted_resources(
    contained: &mut GatewayConfig,
    current: &K8sGrantedReferences,
    previous: Option<&K8sGrantedReferences>,
    containment: &dyn Fn(&str) -> Containment,
) -> K8sGrantedReferences {
    let mut record = K8sGrantedReferences {
        grants: current.grants.clone(),
        uses: current
            .uses
            .iter()
            .filter(|entry| containment(&entry.namespace) == Containment::Published)
            .cloned()
            .collect(),
        routes: withdraw_unadmitted_routes(
            contained,
            &current.routes,
            previous.map(|previous| &previous.routes),
            containment,
        ),
        virtual_services: current
            .virtual_services
            .iter()
            .filter(|(namespace, _)| containment(namespace) == Containment::Published)
            .chain(
                previous
                    .into_iter()
                    .flat_map(|previous| &previous.virtual_services)
                    .filter(|(namespace, _)| containment(namespace) != Containment::Published),
            )
            .map(|(namespace, names)| (namespace.clone(), names.clone()))
            .collect(),
    };
    let mut verdicts: HashMap<&GrantedReference, bool> = HashMap::new();
    let mut revoked: Vec<&GrantedReferenceUse> = Vec::new();
    for entry in previous.into_iter().flat_map(|previous| &previous.uses) {
        let containment = containment(&entry.namespace);
        if containment == Containment::Published {
            continue;
        }
        let permitted = entry.references.iter().any(|reference| {
            *verdicts
                .entry(reference)
                .or_insert_with(|| current.permits(reference))
        });
        if permitted || containment == Containment::HeldUnedited {
            record.uses.push(entry.clone());
        } else {
            revoked.push(entry);
        }
    }
    if !revoked.is_empty() {
        let mut withdrawal =
            Withdrawal::new(contained, gateway_api::backend_ref_not_permitted_fault());
        for entry in revoked {
            if withdrawal.withdraw(entry) {
                log_withdrawal(entry);
            }
        }
        withdrawal.finish();
    }
    record
}

fn log_withdrawal(entry: &GrantedReferenceUse) {
    for reference in &entry.references {
        warn!(
            namespace = %sanitize_startup_scalar(&entry.namespace),
            from_namespace = %sanitize_startup_scalar(&reference.from_namespace),
            from_kind = %sanitize_startup_scalar(&reference.from_kind),
            to_namespace = %sanitize_startup_scalar(&reference.to_namespace),
            to_kind = %sanitize_startup_scalar(&reference.to_kind),
            to_name = %sanitize_startup_scalar(&reference.to_name),
            "No ReferenceGrant permits a cross-namespace reference any more; withdrawing it from \
             the last accepted Kubernetes resources its namespace is held on"
        );
    }
}

/// `(namespace, id)` of a proxy or upstream.
type ResourceId = (String, String);

/// Edits the restored resources of one contained translation in place.
pub(super) struct Withdrawal<'a> {
    config: &'a mut GatewayConfig,
    /// The dispatch-rule fault that answers a request nothing serves any more.
    fault: Value,
    /// Positions in `config`. Nothing is removed from these collections while
    /// they are in use.
    proxies: HashMap<ResourceId, usize>,
    upstreams: HashMap<ResourceId, usize>,
    /// The dispatch plugin of each proxy, by the proxy's id.
    dispatch_plugins: HashMap<ResourceId, usize>,
    edited_upstreams: BTreeSet<ResourceId>,
    edited_plugins: BTreeSet<usize>,
    /// Proxies whose default backend is gone.
    proxies_without_default: BTreeSet<usize>,
    /// `(namespace, gateway, listener)` of listeners that lost a certificate.
    listeners: HashSet<(String, String, String)>,
}

impl<'a> Withdrawal<'a> {
    pub(super) fn new(config: &'a mut GatewayConfig, fault: Value) -> Self {
        let mut proxies = HashMap::new();
        for (position, proxy) in config.proxies.iter().enumerate() {
            proxies
                .entry((proxy.namespace.clone(), proxy.id.clone()))
                .or_insert(position);
        }
        let mut upstreams = HashMap::new();
        for (position, upstream) in config.upstreams.iter().enumerate() {
            upstreams
                .entry((upstream.namespace.clone(), upstream.id.clone()))
                .or_insert(position);
        }
        let mut dispatch_plugins = HashMap::new();
        for (position, plugin) in config.plugin_configs.iter().enumerate() {
            if plugin.plugin_name == DISPATCH_PLUGIN_NAME
                && let Some(proxy_id) = plugin.proxy_id.as_ref()
            {
                dispatch_plugins
                    .entry((plugin.namespace.clone(), proxy_id.clone()))
                    .or_insert(position);
            }
        }
        Self {
            config,
            fault,
            proxies,
            upstreams,
            dispatch_plugins,
            edited_upstreams: BTreeSet::new(),
            edited_plugins: BTreeSet::new(),
            proxies_without_default: BTreeSet::new(),
            listeners: HashSet::new(),
        }
    }

    /// Withdraw one use. `false` when the restored resources do not contain it.
    fn withdraw(&mut self, entry: &GrantedReferenceUse) -> bool {
        let resource = |id: &str| (entry.namespace.clone(), id.to_string());
        match &entry.site {
            GrantedReferenceSite::UpstreamTarget {
                upstream_id,
                host,
                port,
            } => self.withdraw_upstream_target(resource(upstream_id), host, *port),
            GrantedReferenceSite::ProxyBackend {
                proxy_id,
                host,
                port,
            } => self.withdraw_proxy_backend(&resource(proxy_id), host, *port),
            GrantedReferenceSite::DispatchRule {
                proxy_id,
                rule_index,
                host,
                port,
            } => self.withdraw_dispatch_destination(&resource(proxy_id), *rule_index, host, *port),
            GrantedReferenceSite::UdpAmplification { proxy_id } => {
                self.withdraw_udp_amplification(&resource(proxy_id))
            }
            GrantedReferenceSite::ListenerCertificates { gateway, listener } => {
                let owned = self
                    .config
                    .frontend_tls_certificate_sources
                    .iter()
                    .any(|source| {
                        source.namespace == entry.namespace
                            && source.gateway == *gateway
                            && source.listener == *listener
                    });
                if owned {
                    self.listeners.insert((
                        entry.namespace.clone(),
                        gateway.clone(),
                        listener.clone(),
                    ));
                }
                owned
            }
        }
    }

    /// Point the target at the no-backend placeholder. It keeps its weight, so
    /// its share of the traffic fails instead of moving to the other targets.
    fn withdraw_upstream_target(&mut self, upstream: ResourceId, host: &str, port: u16) -> bool {
        let Some(targets) = self
            .upstreams
            .get(&upstream)
            .and_then(|&position| self.config.upstreams.get_mut(position))
            .map(|upstream| &mut upstream.targets)
        else {
            return false;
        };
        let mut withdrawn = false;
        for target in targets
            .iter_mut()
            .filter(|target| target.port == port && target.host.eq_ignore_ascii_case(host))
        {
            *target = UpstreamTarget {
                host: ZERO_WEIGHT_BACKEND_HOST.to_string(),
                port: ZERO_WEIGHT_BACKEND_PORT,
                service_port_policy_key: None,
                weight: target.weight,
                tags: HashMap::new(),
                locality: None,
                path: None,
            };
            withdrawn = true;
        }
        if withdrawn {
            self.edited_upstreams.insert(upstream);
        }
        withdrawn
    }

    fn withdraw_proxy_backend(&mut self, proxy: &ResourceId, host: &str, port: u16) -> bool {
        let Some(&position) = self.proxies.get(proxy) else {
            return false;
        };
        let Some(proxy) = self.config.proxies.get_mut(position).filter(|proxy| {
            proxy.upstream_id.is_none()
                && proxy.backend_port == port
                && proxy.backend_host.eq_ignore_ascii_case(host)
        }) else {
            return false;
        };
        proxy.backend_host = ZERO_WEIGHT_BACKEND_HOST.to_string();
        proxy.backend_port = ZERO_WEIGHT_BACKEND_PORT;
        self.proxies_without_default.insert(position);
        true
    }

    fn withdraw_dispatch_destination(
        &mut self,
        proxy: &ResourceId,
        rule_index: usize,
        host: &str,
        port: u16,
    ) -> bool {
        let Some(&position) = self.dispatch_plugins.get(proxy) else {
            return false;
        };
        let Some(rule) = self
            .config
            .plugin_configs
            .get_mut(position)
            .and_then(dispatch_rules_mut)
            .and_then(|rules| rules.get_mut(rule_index))
            .filter(|rule| {
                direct_destination(rule).is_some_and(|(rule_host, rule_port)| {
                    rule_port == port && rule_host.eq_ignore_ascii_case(host)
                })
            })
        else {
            return false;
        };
        rule["destination"] = no_backend_destination();
        refuse_requests_of_rule(rule, &self.fault);
        self.edited_plugins.insert(position);
        true
    }

    /// Withdraw everything one route serves through one proxy: `rules` are the
    /// positions of its dispatch rules, and `owns_default` says whether the
    /// proxy's default backend is this route's. What its rules did to a request
    /// besides naming a backend (a redirect, a header filter) goes too. `false`
    /// when the restored resources have no such proxy.
    pub(super) fn withdraw_route(
        &mut self,
        namespace: &str,
        proxy_id: &str,
        rules: &[usize],
        owns_default: bool,
    ) -> bool {
        let id = (namespace.to_string(), proxy_id.to_string());
        let Some(&position) = self.proxies.get(&id) else {
            return false;
        };
        if let Some(&plugin_position) = self.dispatch_plugins.get(&id)
            && let Some(dispatch_rules) = self
                .config
                .plugin_configs
                .get_mut(plugin_position)
                .and_then(dispatch_rules_mut)
        {
            for &index in rules {
                if let Some(rule) = dispatch_rules.get_mut(index) {
                    let matched = rule.get("match").cloned().unwrap_or_else(|| json!({}));
                    *rule = refusing_rule(matched, &self.fault);
                }
            }
            self.edited_plugins.insert(plugin_position);
        }
        if owns_default && let Some(proxy) = self.config.proxies.get_mut(position) {
            proxy.upstream_id = None;
            proxy.backend_host = ZERO_WEIGHT_BACKEND_HOST.to_string();
            proxy.backend_port = ZERO_WEIGHT_BACKEND_PORT;
            self.proxies_without_default.insert(position);
        }
        true
    }

    /// Take back a limit looser than the default. A stricter one stays: this
    /// step cannot tell which of several policies set it, and keeping it never
    /// lets more traffic through.
    fn withdraw_udp_amplification(&mut self, proxy: &ResourceId) -> bool {
        let Some(factor) = self
            .proxies
            .get(proxy)
            .and_then(|&position| self.config.proxies.get_mut(position))
            .and_then(|proxy| proxy.udp_max_response_amplification_factor.as_mut())
        else {
            return false;
        };
        // `0` is the explicit "unlimited" value.
        if *factor > 0.0 && *factor <= DEFAULT_UDP_AMPLIFICATION_FACTOR {
            return false;
        }
        *factor = DEFAULT_UDP_AMPLIFICATION_FACTOR;
        true
    }

    pub(super) fn finish(mut self) {
        self.withdraw_listener_certificates();
        self.refuse_requests_of_drained_upstreams();
        for position in std::mem::take(&mut self.proxies_without_default) {
            self.refuse_default_requests(position);
        }
        for position in std::mem::take(&mut self.edited_plugins) {
            if let Some(plugin) = self.config.plugin_configs.get_mut(position) {
                bound_dispatch_config(plugin, &self.fault);
            }
        }
    }

    fn withdraw_listener_certificates(&mut self) {
        if self.listeners.is_empty() {
            return;
        }
        let config = &mut *self.config;
        let (withdrawn, kept): (Vec<_>, Vec<_>) =
            std::mem::take(&mut config.frontend_tls_certificate_sources)
                .into_iter()
                .partition(|source| {
                    self.listeners.contains(&(
                        source.namespace.clone(),
                        source.gateway.clone(),
                        source.listener.clone(),
                    ))
                });
        config.frontend_tls_certificate_sources = kept;
        // The single-certificate block repeats one source. Normalizing the
        // composed configuration picks the next default from the sources left.
        if withdrawn.iter().any(|source| {
            config.frontend_tls_source_namespace.as_ref() == Some(&source.namespace)
                && config.frontend_tls_cert_path.as_ref() == Some(&source.cert_path)
        }) {
            config.frontend_tls_cert_path = None;
            config.frontend_tls_key_path = None;
            config.frontend_tls_source_namespace = None;
        }
    }

    /// An upstream with no target left to dial answers nothing: refuse the
    /// requests of every rule and default that uses it.
    fn refuse_requests_of_drained_upstreams(&mut self) {
        let drained: BTreeSet<ResourceId> = std::mem::take(&mut self.edited_upstreams)
            .into_iter()
            .filter(|id| {
                self.upstreams
                    .get(id)
                    .and_then(|&position| self.config.upstreams.get(position))
                    .is_some_and(|upstream| {
                        upstream
                            .targets
                            .iter()
                            .all(|target| target.host == ZERO_WEIGHT_BACKEND_HOST)
                    })
            })
            .collect();
        if drained.is_empty() {
            return;
        }
        for (position, plugin) in self.config.plugin_configs.iter_mut().enumerate() {
            if plugin.plugin_name != DISPATCH_PLUGIN_NAME {
                continue;
            }
            let namespace = plugin.namespace.clone();
            for rule in dispatch_rules_mut(plugin).into_iter().flatten() {
                let uses_drained_upstream = rule
                    .pointer("/destination/upstream_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| drained.contains(&(namespace.clone(), id.to_string())));
                if uses_drained_upstream {
                    refuse_requests_of_rule(rule, &self.fault);
                    self.edited_plugins.insert(position);
                }
            }
        }
        for (position, proxy) in self.config.proxies.iter().enumerate() {
            if let Some(upstream_id) = proxy.upstream_id.as_ref()
                && drained.contains(&(proxy.namespace.clone(), upstream_id.clone()))
            {
                self.proxies_without_default.insert(position);
            }
        }
    }

    /// Answer the requests that would reach the default backend of an HTTP
    /// proxy. A stream proxy has no response to send: its connections and
    /// sessions fail on the placeholder.
    fn refuse_default_requests(&mut self, position: usize) {
        let Some(proxy) = self.config.proxies.get_mut(position) else {
            return;
        };
        if proxy
            .backend_scheme
            .is_some_and(|scheme| scheme.is_stream())
        {
            return;
        }
        let id = (proxy.namespace.clone(), proxy.id.clone());
        if let Some(&plugin_position) = self.dispatch_plugins.get(&id) {
            let Some(plugin) = self.config.plugin_configs.get_mut(plugin_position) else {
                return;
            };
            // Unmatched requests are already refused, so nothing reaches the
            // default backend.
            if plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool)
                == Some(true)
            {
                return;
            }
            if let Some(rules) = dispatch_rules_mut(plugin) {
                rules.push(refusing_rule(json!({}), &self.fault));
                self.edited_plugins.insert(plugin_position);
            }
            return;
        }
        let Some(plugin) = mesh_route_dispatch_plugin_from_rules(
            &id.1,
            &id.0,
            vec![refusing_rule(json!({}), &self.fault)],
            false,
        ) else {
            return;
        };
        attach_route_plugins_to_proxy(proxy, std::slice::from_ref(&plugin));
        self.config.plugin_configs.push(plugin);
    }
}

fn dispatch_rules_mut(plugin: &mut PluginConfig) -> Option<&mut Vec<Value>> {
    plugin.config.get_mut("rules").and_then(Value::as_array_mut)
}

fn no_backend_destination() -> Value {
    json!({
        "backend_host": ZERO_WEIGHT_BACKEND_HOST,
        "backend_port": ZERO_WEIGHT_BACKEND_PORT,
    })
}

/// Answer every request the rule matches with `fault`. A redirect already
/// answers them without a backend.
fn refuse_requests_of_rule(rule: &mut Value, fault: &Value) {
    let redirects = rule.get("redirect").is_some_and(Value::is_object);
    if !redirects {
        rule["fault"] = fault.clone();
    }
}

/// A rule that does nothing but answer the requests `matched` selects with
/// `fault`. An empty `matched` selects every request.
fn refusing_rule(matched: Value, fault: &Value) -> Value {
    json!({
        "match": matched,
        "destination": no_backend_destination(),
        "fault": fault,
    })
}

/// Refuse every request of a proxy whose dispatch configuration outgrew the
/// plugin size limit through the edits. A data plane would reject it, which
/// would keep what was withdrawn in service.
fn bound_dispatch_config(plugin: &mut PluginConfig, fault: &Value) {
    let fits = serde_json::to_string(&plugin.config)
        .is_ok_and(|config| config.len() <= MAX_PLUGIN_CONFIG_SIZE);
    if !fits {
        plugin.config = json!({
            "rules": [refusing_rule(json!({}), fault)],
            "reject_unmatched": false,
        });
    }
}
