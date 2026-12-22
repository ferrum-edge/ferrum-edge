//! Gateway API routes a translation serves because a listener admitted them.
//!
//! `allowedRoutes` of a Gateway or ListenerSet listener decides which routes may
//! attach to it. Translation reads it again every time. A namespace the
//! publication gate holds on its last accepted resources
//! (`k8s_controller::reconciler`) is the exception, so this record names, for
//! every generated route proxy, the routes behind it and the listeners that
//! admitted them. The gate checks them against the current listeners and
//! withdraws the routes that are not admitted any more, the way
//! [`super::granted_references`] withdraws a reference without a grant.
//!
//! The proxy and its route-table slot stay: an HTTP or gRPC request that a
//! withdrawn route would have served is answered with a 500 instead of being
//! handed to another route, and a stream proxy dials the unresolvable
//! no-backend placeholder.
//!
//! VirtualService and Service-parent (GAMMA) routes attach to no listener.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;
use tracing::warn;

use super::gateway_api;
use super::granted_references::{
    Containment, DISPATCH_PLUGIN_NAME, RouteIdentity, Withdrawal, route_identity,
};
use super::{
    GatewayApiAllowedRoutesNamespaces, GatewayApiListenerKey, K8sAccumulator, K8sObject,
    K8sResourceKey, namespaced_resource_key,
};
use crate::config::types::GatewayConfig;
use crate::startup::sanitize_startup_scalar;

/// What one listener's `allowedRoutes` permits.
#[derive(Debug, Clone)]
struct ListenerAdmission {
    route_kinds: HashSet<String>,
    namespaces: GatewayApiAllowedRoutesNamespaces,
}

/// What one route serves through one generated proxy.
#[derive(Debug, Clone)]
struct AdmittedRoute {
    /// Namespace and id of the proxy.
    namespace: String,
    proxy_id: String,
    route: RouteIdentity,
    /// The listeners the proxy serves this route on.
    listeners: Vec<GatewayApiListenerKey>,
    /// Positions of the route's rules in the proxy's dispatch plugin.
    rules: Vec<usize>,
    /// Whether requests no rule matches go to this route's backend.
    owns_default: bool,
}

/// The listeners of one translation, and the routes it serves through them.
#[derive(Debug, Clone, Default)]
pub(super) struct AdmittedRoutes {
    listeners: HashMap<GatewayApiListenerKey, ListenerAdmission>,
    /// Kept only while a listener selects namespaces by label.
    namespace_labels: HashMap<String, HashMap<String, String>>,
    routes: Vec<AdmittedRoute>,
}

impl AdmittedRoutes {
    /// Whether the current listeners still admit `entry`.
    ///
    /// Two listeners behind one TCP or UDP proxy share its port, and the port
    /// stays open while either admits the route. Those behind one TLSRoute
    /// proxy each contributed their own SNI hostnames, so all of them have to.
    fn admits(&self, entry: &AdmittedRoute) -> bool {
        let mut listeners = entry.listeners.iter();
        let admitted =
            |listener: &GatewayApiListenerKey| self.parent_admits(listener, &entry.route);
        if entry.route.0 == "TLSRoute" {
            listeners.all(admitted)
        } else {
            listeners.any(admitted)
        }
    }

    /// The listener decides while it exists. Once it was removed or renamed,
    /// the route stays while its Gateway or ListenerSet admits it on another
    /// listener: the owner of the listener still accepts this route, and a held
    /// namespace keeps its last accepted ports anyway. A parent without any
    /// listener admits nothing.
    fn parent_admits(&self, key: &GatewayApiListenerKey, route: &RouteIdentity) -> bool {
        if let Some(listener) = self.listeners.get(key) {
            return self.listener_admits(key, listener, route);
        }
        self.listeners.iter().any(|(sibling, listener)| {
            sibling.parent_kind == key.parent_kind
                && sibling.namespace == key.namespace
                && sibling.gateway == key.gateway
                && self.listener_admits(sibling, listener, route)
        })
    }

    fn listener_admits(
        &self,
        key: &GatewayApiListenerKey,
        listener: &ListenerAdmission,
        (kind, namespace, _): &RouteIdentity,
    ) -> bool {
        listener.route_kinds.contains(kind)
            && match &listener.namespaces {
                GatewayApiAllowedRoutesNamespaces::Same => *namespace == key.namespace,
                GatewayApiAllowedRoutesNamespaces::All => true,
                GatewayApiAllowedRoutesNamespaces::Selector(selector) => {
                    self.namespace_labels.get(namespace).is_some_and(|labels| {
                        gateway_api::namespace_selector_matches(labels, selector)
                    })
                }
                GatewayApiAllowedRoutesNamespaces::Invalid => false,
            }
    }
}

/// The listeners behind the stream proxies built so far. An HTTP or gRPC route
/// proxy already has its listener on record in the accumulator.
#[derive(Debug, Default)]
pub(super) struct StreamRouteRecorder(Vec<AdmittedRoute>);

impl StreamRouteRecorder {
    /// Record a TCPRoute, TLSRoute or UDPRoute proxy. A proxy without a
    /// listener comes from a route that names no Gateway, so none admits it.
    pub(super) fn record(
        &mut self,
        namespace: &str,
        proxy_id: &str,
        route: &K8sObject,
        listeners: &[GatewayApiListenerKey],
    ) {
        if listeners.is_empty() {
            return;
        }
        self.0.push(AdmittedRoute {
            namespace: namespace.to_string(),
            proxy_id: proxy_id.to_string(),
            route: route_identity(&K8sResourceKey::from_object(route)),
            listeners: listeners.to_vec(),
            rules: Vec::new(),
            owns_default: true,
        });
    }
}

impl K8sAccumulator {
    /// Call once every dispatch rule has its final position, and before the
    /// rules lose the metadata that names their source route.
    pub(super) fn take_admitted_routes(&mut self) -> AdmittedRoutes {
        let mut routes = std::mem::take(&mut self.stream_routes).0;
        self.locate_admitted_http_routes(&mut routes);
        let listeners: HashMap<_, _> = std::mem::take(&mut self.gateway_api_listener_policies)
            .into_iter()
            .map(|(key, policy)| {
                (
                    key,
                    ListenerAdmission {
                        route_kinds: policy.route_kinds,
                        namespaces: policy.namespaces,
                    },
                )
            })
            .collect();
        let selects_by_label = listeners.values().any(|listener| {
            matches!(
                listener.namespaces,
                GatewayApiAllowedRoutesNamespaces::Selector(_)
            )
        });
        let namespace_labels = if selects_by_label {
            std::mem::take(&mut self.namespace_labels)
        } else {
            HashMap::new()
        };
        AdmittedRoutes {
            listeners,
            namespace_labels,
            routes,
        }
    }

    fn locate_admitted_http_routes(&self, routes: &mut Vec<AdmittedRoute>) {
        let mut dispatch_plugins = HashMap::new();
        for plugin in &self.config.plugin_configs {
            if plugin.plugin_name == DISPATCH_PLUGIN_NAME
                && let Some(proxy_id) = plugin.proxy_id.as_deref()
            {
                dispatch_plugins
                    .entry((plugin.namespace.as_str(), proxy_id))
                    .or_insert(plugin);
            }
        }
        for proxy in &self.config.proxies {
            let Some(key) = namespaced_resource_key(&proxy.namespace, &proxy.id) else {
                continue;
            };
            // Same-kind routes admitted on one listener share a proxy.
            let Some(listener) = self
                .gateway_api_route_proxy_listeners
                .get(&key)
                .and_then(Option::as_ref)
            else {
                continue;
            };
            let Some(kind) = self.gateway_api_route_proxy_kinds.get(&key) else {
                continue;
            };
            let default_owner = self
                .gateway_api_route_proxy_default_owners
                .get(&key)
                .or_else(|| self.gateway_api_route_proxy_owners.get(&key))
                .map(route_identity);
            let mut rules_by_route: BTreeMap<RouteIdentity, Vec<usize>> = BTreeMap::new();
            if let Some(owner) = default_owner.as_ref() {
                rules_by_route.insert(owner.clone(), Vec::new());
            }
            let rules = dispatch_plugins
                .get(&(proxy.namespace.as_str(), proxy.id.as_str()))
                .and_then(|plugin| plugin.config.get("rules"))
                .and_then(Value::as_array);
            for (index, rule) in rules.into_iter().flatten().enumerate() {
                if let Some((namespace, name)) = gateway_api::dispatch_rule_source_route(rule) {
                    rules_by_route
                        .entry((kind.clone(), namespace.to_string(), name.to_string()))
                        .or_default()
                        .push(index);
                }
            }
            routes.extend(
                rules_by_route
                    .into_iter()
                    .map(|(route, rules)| AdmittedRoute {
                        namespace: proxy.namespace.clone(),
                        proxy_id: proxy.id.clone(),
                        owns_default: default_owner.as_ref() == Some(&route),
                        route,
                        listeners: vec![listener.clone()],
                        rules,
                    }),
            );
        }
    }
}

/// Withdraw, from the resources `contained` restored for the held namespaces,
/// every route that `current`'s listeners no longer admit. Returns the record
/// that describes `contained`; see
/// [`withdraw_unpermitted_resources`](super::granted_references::withdraw_unpermitted_resources).
pub(super) fn withdraw_unadmitted_routes(
    contained: &mut GatewayConfig,
    current: &AdmittedRoutes,
    previous: Option<&AdmittedRoutes>,
    containment: &dyn Fn(&str) -> Containment,
) -> AdmittedRoutes {
    let mut record = AdmittedRoutes {
        listeners: current.listeners.clone(),
        namespace_labels: current.namespace_labels.clone(),
        routes: current
            .routes
            .iter()
            .filter(|entry| containment(&entry.namespace) == Containment::Published)
            .cloned()
            .collect(),
    };
    let mut unadmitted = Vec::new();
    for entry in previous.into_iter().flat_map(|previous| &previous.routes) {
        match containment(&entry.namespace) {
            Containment::Published => {}
            Containment::Held if !current.admits(entry) => unadmitted.push(entry),
            Containment::Held | Containment::HeldUnedited => record.routes.push(entry.clone()),
        }
    }
    if !unadmitted.is_empty() {
        let mut withdrawal = Withdrawal::new(contained, gateway_api::route_not_admitted_fault());
        for entry in unadmitted {
            if withdrawal.withdraw_route(
                &entry.namespace,
                &entry.proxy_id,
                &entry.rules,
                entry.owns_default,
            ) {
                log_withdrawal(entry);
            }
        }
        withdrawal.finish();
    }
    record
}

fn log_withdrawal(entry: &AdmittedRoute) {
    let (kind, namespace, name) = &entry.route;
    warn!(
        namespace = %sanitize_startup_scalar(&entry.namespace),
        proxy_id = %sanitize_startup_scalar(&entry.proxy_id),
        route_kind = %sanitize_startup_scalar(kind),
        route_namespace = %sanitize_startup_scalar(namespace),
        route_name = %sanitize_startup_scalar(name),
        "No listener of the Gateway admits a route any more; withdrawing it from the last \
         accepted Kubernetes resources its namespace is held on"
    );
}
