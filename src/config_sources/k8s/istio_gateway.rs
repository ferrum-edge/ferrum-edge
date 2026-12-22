//! Istio `Gateway` (`networking.istio.io`) admission of VirtualService L4 routes.
//!
//! A `tcp[]` or `tls[]` route bound to a named gateway opens a listening port in
//! that gateway's data planes, so the Gateway decides which routes they are, as
//! in Istio: one of its `spec.servers[]` must declare the port, carry that kind
//! of route, and list a host that admits the route from the VirtualService's
//! namespace. A Gateway that does not exist, or that this controller does not
//! watch, admits nothing.
//!
//! The Gateway is read for this decision alone. It produces no Ferrum resource
//! and gets no status. `spec.selector` is not read either: a data plane names
//! the Gateway it serves with `FERRUM_STREAM_GATEWAY_REF`.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use super::K8sObject;

/// [`K8sObject::kind`] of an Istio `Gateway`.
///
/// The Gateway API has a kind of the same name, and translation and status code
/// tells objects apart by `kind` alone. Istio's Gateway therefore gets a name of
/// its own where a watched object is converted ([`k8s_object_kind`]), so that no
/// `"Gateway"` check can take it for a Gateway API one.
pub const ISTIO_GATEWAY_KIND: &str = "IstioGateway";

/// The [`K8sObject::kind`] of a Kubernetes object of this version and kind.
pub fn k8s_object_kind<'a>(api_version: &str, kind: &'a str) -> &'a str {
    let is_istio_networking = api_version
        .split_once('/')
        .is_some_and(|(group, _)| group == super::istio::ISTIO_NETWORKING_GROUP);
    if is_istio_networking && kind == "Gateway" {
        ISTIO_GATEWAY_KIND
    } else {
        kind
    }
}

/// The VirtualService L4 route lists a Gateway server can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GatewayRouteKind {
    Tcp,
    Tls,
}

impl GatewayRouteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }
}

/// Why no data plane of a named gateway serves a VirtualService L4 route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GatewayRouteRefusalReason {
    /// `spec.exportTo` leaves out the Gateway's namespace.
    NotExported,
    /// The Gateway is absent, or admits no VirtualService of this namespace.
    /// One reason for both, so that a namespace the Gateway does not admit
    /// cannot learn from it which Gateways exist elsewhere.
    NotPermitted,
    /// No server that admits this namespace declares the route's port.
    PortNotDeclared,
    /// The server on that port does not carry this kind of route.
    ServerMismatch,
    /// The server on that port admits other hosts from this namespace.
    HostNotAdmitted,
}

impl GatewayRouteRefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotExported => "not_exported",
            Self::NotPermitted => "not_permitted",
            Self::PortNotDeclared => "port_not_declared",
            Self::ServerMismatch => "server_mismatch",
            Self::HostNotAdmitted => "host_not_admitted",
        }
    }

    /// What the operator has to look at.
    pub fn message(self) -> &'static str {
        match self {
            Self::NotExported => "spec.exportTo does not list the Gateway's namespace",
            Self::NotPermitted => {
                "no networking.istio.io Gateway of this name admits this VirtualService's \
                 namespace: it does not exist, this controller does not watch it, or none of its \
                 servers[].hosts[] entries is for this namespace"
            }
            Self::PortNotDeclared => {
                "no servers[] entry of the Gateway that admits this namespace declares this port"
            }
            Self::ServerMismatch => {
                "the Gateway's server on this port does not carry this kind of route: tcp[] needs \
                 a TCP, MONGO, REDIS or MYSQL server without tls, tls[] needs a server with \
                 tls.mode PASSTHROUGH, and a server bound to one address (servers[].bind) is not \
                 supported"
            }
            Self::HostNotAdmitted => {
                "the Gateway's server on this port does not admit the hosts of this route from \
                 this namespace: tcp[] needs one spec.hosts entry that overlaps a server host, \
                 tls[] needs every sniHosts entry covered by the server hosts"
            }
        }
    }
}

/// One L4 route binding that no data plane of the named gateway serves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GatewayRouteRefusal {
    /// Canonical `namespace/name` of the Gateway.
    pub gateway: String,
    pub route: GatewayRouteKind,
    pub port: u16,
    pub reason: GatewayRouteRefusalReason,
}

/// The named-gateway bindings of one VirtualService that are not served.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualServiceGatewayRefusals {
    pub refusals: BTreeSet<GatewayRouteRefusal>,
    /// Whether any other `tcp[]` / `tls[]` binding of the VirtualService is.
    pub serves_other_l4_routes: bool,
}

/// The VirtualService namespaces a set of `servers[].hosts[]` entries admits.
#[derive(Debug, Default)]
struct AdmittedNamespaces {
    every: bool,
    named: HashSet<String>,
}

impl AdmittedNamespaces {
    fn admit(&mut self, namespace: Option<&str>) {
        match namespace {
            None => self.every = true,
            Some(namespace) => {
                self.named.insert(namespace.to_string());
            }
        }
    }

    fn contains(&self, namespace: &str) -> bool {
        self.every || self.named.contains(namespace)
    }
}

/// The hosts one port admits for one kind of route.
#[derive(Debug, Default)]
struct AdmittedHosts {
    namespaces: AdmittedNamespaces,
    exact: HashMap<String, AdmittedNamespaces>,
    /// `*.example.com` under `example.com`, and `*` under the empty name.
    wildcard: HashMap<String, AdmittedNamespaces>,
}

impl AdmittedHosts {
    fn admit(&mut self, host: &str, namespace: Option<&str>) {
        self.namespaces.admit(namespace);
        let host = host.to_ascii_lowercase();
        let namespaces = match wildcard_domain(&host) {
            Some(domain) => self.wildcard.entry(domain.to_string()).or_default(),
            None => self.exact.entry(host).or_default(),
        };
        namespaces.admit(namespace);
    }

    /// Whether every name `host` stands for is admitted from `namespace`.
    fn covers(&self, host: &str, namespace: &str) -> bool {
        let admits = |hosts: &HashMap<String, AdmittedNamespaces>, name: &str| {
            hosts
                .get(name)
                .is_some_and(|namespaces| namespaces.contains(namespace))
        };
        let wildcard = wildcard_domain(host);
        (wildcard.is_none() && admits(&self.exact, host))
            || enclosing_domains(wildcard.unwrap_or(host))
                .any(|domain| admits(&self.wildcard, domain))
    }

    /// Whether a host admitted from `namespace` falls under one of `domains`,
    /// the wildcards of a VirtualService's `spec.hosts`.
    fn falls_under(&self, domains: &HashSet<&str>, namespace: &str) -> bool {
        !domains.is_empty()
            && self
                .exact
                .iter()
                .chain(&self.wildcard)
                .filter(|(_, namespaces)| namespaces.contains(namespace))
                .any(|(name, _)| enclosing_domains(name).any(|domain| domains.contains(domain)))
    }
}

/// The domain a wildcard host stands for the names of: `example.com` for
/// `*.example.com`, and the empty name for `*`.
fn wildcard_domain(host: &str) -> Option<&str> {
    if host == "*" {
        Some("")
    } else {
        host.strip_prefix("*.")
    }
}

/// `name`, each of its parent domains, and the empty name. `name` comes first
/// because `*.example.com` includes `example.com`, as it does for the
/// `tls[].match.sniHosts` of a VirtualService.
fn enclosing_domains(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| {
        (!name.is_empty()).then(|| name.split_once('.').map_or("", |(_, parent)| parent))
    })
}

/// What the servers of one Gateway port admit.
#[derive(Debug, Default)]
struct GatewayPort {
    namespaces: AdmittedNamespaces,
    tcp: AdmittedHosts,
    tls: AdmittedHosts,
}

#[derive(Debug, Default)]
struct Gateway {
    namespaces: AdmittedNamespaces,
    ports: HashMap<u16, GatewayPort>,
}

/// The Istio Gateways of one snapshot, by canonical `namespace/name`.
#[derive(Debug, Default)]
pub(crate) struct IstioGatewayIndex(HashMap<String, Gateway>);

/// The hosts of a VirtualService's `tcp[]` routes, which are its `spec.hosts`.
pub(super) struct TcpRouteHosts<'a> {
    hosts: &'a [String],
    /// Single-label hosts, which Istio reads as Services of the
    /// VirtualService's namespace.
    services: Vec<String>,
    wildcard_domains: HashSet<&'a str>,
}

impl<'a> TcpRouteHosts<'a> {
    pub(super) fn new(hosts: &'a [String], namespace: &str, cluster_domain: &str) -> Self {
        let cluster_domain = cluster_domain.trim_matches('.').to_ascii_lowercase();
        Self {
            hosts,
            services: hosts
                .iter()
                .filter(|host| !host.contains(['*', '.', ':']))
                .map(|host| format!("{host}.{namespace}.svc.{cluster_domain}"))
                .collect(),
            wildcard_domains: hosts
                .iter()
                .filter_map(|host| wildcard_domain(host))
                .collect(),
        }
    }
}

/// The hosts a route has to be admitted for.
pub(super) enum GatewayRouteHosts<'a> {
    /// `tcp[]`: one host has to overlap a server host. TCP carries no host, so
    /// the hosts only choose the VirtualServices of a server.
    Tcp(&'a TcpRouteHosts<'a>),
    /// `tls[]`: the server hosts have to cover every SNI name of the route.
    Tls(&'a [String]),
}

impl GatewayRouteHosts<'_> {
    pub(super) fn kind(&self) -> GatewayRouteKind {
        match self {
            Self::Tcp(_) => GatewayRouteKind::Tcp,
            Self::Tls(_) => GatewayRouteKind::Tls,
        }
    }
}

impl IstioGatewayIndex {
    /// Index what an Istio `Gateway` admits. A malformed server, or one that
    /// Ferrum cannot serve as declared, admits no route.
    pub(super) fn collect(&mut self, object: &K8sObject) {
        let namespace = object.metadata.namespace.as_str();
        let gateway = self
            .0
            .entry(format!("{namespace}/{}", object.metadata.name))
            .or_default();
        let servers = object.spec.get("servers").and_then(Value::as_array);
        for server in servers.into_iter().flatten() {
            let Some(port) = server_port(server) else {
                continue;
            };
            let kind = server_route_kind(server);
            let port = gateway.ports.entry(port).or_default();
            let hosts = server.get("hosts").and_then(Value::as_array);
            for host in hosts.into_iter().flatten().filter_map(Value::as_str) {
                // `[namespace/]dnsName`: `*` or no prefix is every namespace,
                // `.` is the Gateway's own.
                let (admitted, name) = match host.split_once('/') {
                    None => (None, host),
                    Some(("*", name)) => (None, name),
                    Some((".", name)) => (Some(namespace), name),
                    Some((admitted, name)) => (Some(admitted), name),
                };
                gateway.namespaces.admit(admitted);
                port.namespaces.admit(admitted);
                match kind {
                    Some(GatewayRouteKind::Tcp) => port.tcp.admit(name, admitted),
                    Some(GatewayRouteKind::Tls) => port.tls.admit(name, admitted),
                    None => {}
                }
            }
        }
    }

    /// Why `gateway` does not serve a route of `namespace` on `port`, or `None`
    /// when it does. The servers of one port count together, as in Istio.
    pub(super) fn refusal(
        &self,
        gateway: &str,
        namespace: &str,
        port: u16,
        hosts: &GatewayRouteHosts<'_>,
    ) -> Option<GatewayRouteRefusalReason> {
        let Some(gateway) = self
            .0
            .get(gateway)
            .filter(|gateway| gateway.namespaces.contains(namespace))
        else {
            return Some(GatewayRouteRefusalReason::NotPermitted);
        };
        let Some(port) = gateway
            .ports
            .get(&port)
            .filter(|port| port.namespaces.contains(namespace))
        else {
            return Some(GatewayRouteRefusalReason::PortNotDeclared);
        };
        let admitted = match hosts.kind() {
            GatewayRouteKind::Tcp => &port.tcp,
            GatewayRouteKind::Tls => &port.tls,
        };
        if !admitted.namespaces.contains(namespace) {
            return Some(GatewayRouteRefusalReason::ServerMismatch);
        }
        let hosts_admitted = match hosts {
            GatewayRouteHosts::Tcp(route) => {
                route
                    .hosts
                    .iter()
                    .chain(&route.services)
                    .any(|host| admitted.covers(host, namespace))
                    || admitted.falls_under(&route.wildcard_domains, namespace)
            }
            GatewayRouteHosts::Tls(sni_hosts) => sni_hosts
                .iter()
                .all(|host| admitted.covers(host, namespace)),
        };
        (!hosts_admitted).then_some(GatewayRouteRefusalReason::HostNotAdmitted)
    }
}

fn server_port(server: &Value) -> Option<u16> {
    server
        .pointer("/port/number")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
}

/// The routes a server carries in Ferrum, which listens on every address and
/// does not terminate TLS for a VirtualService L4 route.
fn server_route_kind(server: &Value) -> Option<GatewayRouteKind> {
    let every_address = match server.get("bind") {
        None | Some(Value::Null) => true,
        Some(bind) => matches!(bind.as_str(), Some("" | "0.0.0.0" | "::")),
    };
    if !every_address {
        return None;
    }
    let protocol = server
        .pointer("/port/protocol")
        .and_then(Value::as_str)?
        .to_ascii_uppercase();
    let tls = server.get("tls").filter(|tls| !tls.is_null());
    match (protocol.as_str(), tls) {
        ("TCP" | "MONGO" | "REDIS" | "MYSQL", None) => Some(GatewayRouteKind::Tcp),
        ("TLS" | "HTTPS" | "TCP", Some(tls)) if is_passthrough(tls) => Some(GatewayRouteKind::Tls),
        _ => None,
    }
}

/// Whether a server's `tls` block passes TLS through. PASSTHROUGH is the value
/// of an omitted `mode`.
fn is_passthrough(tls: &Value) -> bool {
    match tls.get("mode") {
        None | Some(Value::Null) => tls.is_object(),
        Some(mode) => mode.as_str() == Some("PASSTHROUGH"),
    }
}
