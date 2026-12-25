//! Precomputed VirtualService L4 (`tcp[]` / `tls[]`) match predicates.
//!
//! Cold-path translation admits `sourceLabels`, `sourceSubnets`,
//! `destinationSubnets`, `gateways`, and `sourceNamespace` onto a stream
//! [`Proxy`](crate::config::types::Proxy) as [`StreamMatchCriteria`]. Config
//! normalization compiles that carrier into [`CompiledStreamMatch`] so the
//! TCP/TLS accept path can evaluate AND-within-arm / OR-across-arms semantics
//! without allocating or re-parsing CIDRs, labels, or gateway names.
//!
//! Evidence always comes from trustworthy connection / workload metadata
//! (socket peer, `SO_ORIGINAL_DST`, peer SPIFFE, an authoritative local Sidecar
//! workload projection, slice workload labels, and the listener's configured
//! gateway binding). Missing evidence denies any predicate that requires it —
//! never match by absence or client-controlled headers.

use crate::config::db_backend::NamespacedResourceId;
use crate::config::types::{GatewayConfig, Proxy};
use crate::identity::spiffe::SpiffeId;
use crate::request_epoch::RequestEpoch;
use crate::startup::{sanitize_k8s_identifier, sanitize_resource_identifier};
use crate::util::cidr::CidrSet;
use arc_swap::ArcSwapOption;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tracing::info;

/// Reserved Istio gateway token meaning "apply on the mesh / sidecar".
pub const MESH_GATEWAY_TOKEN: &str = "mesh";

/// Managed proxy-id prefix for slice-carried Istio VirtualService L4 routes.
/// Kubernetes object names cannot contain `_`, so this cannot collide with the
/// translator's HTTP VirtualService ids.
pub const ISTIO_VS_L4_PROXY_ID_PREFIX: &str = "istio-vs-l4_";

/// Whether a proxy was translated from a VirtualService `tcp[]`/`tls[]` route.
pub fn is_istio_vs_l4_proxy_id(id: &str) -> bool {
    id.starts_with(ISTIO_VS_L4_PROXY_ID_PREFIX)
}

/// Whether a listener of a process bound to `binding`
/// (`FERRUM_STREAM_GATEWAY_REF`, or none) can ever select `proxy`.
///
/// The binding is fixed for the life of the process. A route this answers
/// `false` for opens no listener, so it must not hold its port here either.
pub fn stream_route_applies_to_gateway(
    proxy: &crate::config::types::Proxy,
    binding: Option<&str>,
) -> bool {
    proxy
        .stream_match
        .as_ref()
        .is_none_or(|criteria| criteria.applies_to_gateway(binding))
}

/// Logs the routes a process opens no listener for because they name other
/// gateways, once per change of that set. The same configuration is prepared
/// and reconciled many times.
#[derive(Debug, Default)]
pub struct OtherGatewayRouteLog(AtomicU64);

impl OtherGatewayRouteLog {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Report `routes`, given as `(namespace, proxy id)`. Returns whether the
    /// set changed since the last call and was logged. An empty set is not
    /// logged.
    pub fn report(&self, routes: &mut [(&str, &str)]) -> bool {
        routes.sort_unstable();
        let fingerprint = if routes.is_empty() {
            0
        } else {
            let mut hasher = DefaultHasher::new();
            routes.hash(&mut hasher);
            hasher.finish()
        };
        let changed = self.0.swap(fingerprint, Ordering::Relaxed) != fingerprint;
        let Some((namespace, route)) = routes.first().filter(|_| changed) else {
            return false;
        };
        info!(
            routes = routes.len(),
            first_namespace = %sanitize_k8s_identifier(namespace),
            first_route = %sanitize_resource_identifier(route),
            "Opening no listener for stream routes whose gateways do not include this process's \
             FERRUM_STREAM_GATEWAY_REF binding"
        );
        true
    }
}

/// Managed upstream-id prefix for the weighted backend set generated for an
/// Istio VirtualService `tcp[]`/`tls[]` split. These upstreams ride the mesh
/// slice next to the [`ISTIO_VS_L4_PROXY_ID_PREFIX`] proxies.
pub const ISTIO_VS_L4_UPSTREAM_ID_PREFIX: &str = "istio-vs-l4-upstream-";

/// Admission bounds for the serialized L4 matcher carrier. These limits keep
/// hand-authored/admin/file config at parity with the public OpenAPI schema and
/// bound cold-path compilation plus SQL/Mongo document size.
pub const MAX_STREAM_MATCH_ARMS: usize = 64;
pub const MAX_STREAM_MATCH_LABELS: usize = 64;
pub const MAX_STREAM_MATCH_SUBNETS: usize = 64;
pub const MAX_STREAM_MATCH_GATEWAYS: usize = 64;
pub const MAX_STREAM_MATCH_CIDR_LENGTH: usize = 64;
pub const MAX_STREAM_MATCH_GATEWAY_LENGTH: usize = 127;

/// Serializable L4 match carrier stored on a stream [`Proxy`](crate::config::types::Proxy).
///
/// An empty `arms` list means "no additional L4 predicates" (port / SNI alone).
/// Non-empty `arms` are OR'd; predicates inside one arm are AND'd. This mirrors
/// Istio `match[]` within one `tcp[]`/`tls[]` route block when multiple matches
/// collapse onto the same listen port (and SNI for TLS).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamMatchCriteria {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub arms: Vec<StreamMatchArm>,
}

/// One AND-combined L4 match arm (one Istio `L4MatchAttributes` object).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamMatchArm {
    /// Exact source-workload label subset. Empty = unconstrained.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_labels: BTreeMap<String, String>,
    /// Exact source-workload namespace. For Sidecar `mesh` applicability this
    /// is resolved from the authoritative local workload during slice apply;
    /// other topologies require exact authenticated source-workload evidence.
    /// `None` = unconstrained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_namespace: Option<String>,
    /// Source IP CIDRs (Istio `sourceSubnets`). Empty = unconstrained.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_subnets: Vec<String>,
    /// Destination IP CIDRs (Istio `destinationSubnets`). Empty = unconstrained.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_subnets: Vec<String>,
    /// Effective gateway names for this arm (`mesh` and/or `ns/name`).
    /// Empty = unconstrained (caller already resolved inheritance).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<String>,
}

impl StreamMatchCriteria {
    /// True when no L4 predicate arms are configured.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.arms.is_empty()
    }

    /// Compile into the allocation-free hot-path matcher. Fails closed on any
    /// unrepresentable CIDR / empty gateway token that slipped past admission.
    pub fn compile(&self) -> Result<CompiledStreamMatch, String> {
        if self.arms.len() > MAX_STREAM_MATCH_ARMS {
            return Err(format!(
                "arms must contain at most {MAX_STREAM_MATCH_ARMS} entries"
            ));
        }
        let mut arms = Vec::with_capacity(self.arms.len());
        for (index, arm) in self.arms.iter().enumerate() {
            arms.push(
                arm.compile()
                    .map_err(|e| format!("stream_match.arms[{index}]: {e}"))?,
            );
        }
        Ok(CompiledStreamMatch { arms })
    }

    /// Whether any arm can match on a listener bound to `binding`
    /// (`FERRUM_STREAM_GATEWAY_REF`, or none).
    pub fn applies_to_gateway(&self, binding: Option<&str>) -> bool {
        self.arms.is_empty() || self.arms.iter().any(|arm| arm.applies_to_gateway(binding))
    }
}

impl StreamMatchArm {
    /// Whether this arm's `gateways` predicate can match on a listener bound to
    /// `binding`. Agrees with the runtime matcher: a missing binding matches
    /// only an arm that names no gateway.
    pub fn applies_to_gateway(&self, binding: Option<&str>) -> bool {
        self.gateways.is_empty()
            || binding.is_some_and(|binding| {
                self.gateways
                    .iter()
                    .any(|gateway| gateway_names_equal(gateway, binding))
            })
    }

    fn compile(&self) -> Result<CompiledStreamMatchArm, String> {
        if self.source_labels.is_empty()
            && self.source_namespace.is_none()
            && self.source_subnets.is_empty()
            && self.destination_subnets.is_empty()
            && self.gateways.is_empty()
        {
            return Err("match arm must contain at least one predicate".to_string());
        }
        if self.source_labels.len() > MAX_STREAM_MATCH_LABELS {
            return Err(format!(
                "source_labels must contain at most {MAX_STREAM_MATCH_LABELS} entries"
            ));
        }
        if self.source_subnets.len() > MAX_STREAM_MATCH_SUBNETS {
            return Err(format!(
                "source_subnets must contain at most {MAX_STREAM_MATCH_SUBNETS} entries"
            ));
        }
        if self.destination_subnets.len() > MAX_STREAM_MATCH_SUBNETS {
            return Err(format!(
                "destination_subnets must contain at most {MAX_STREAM_MATCH_SUBNETS} entries"
            ));
        }
        if self.gateways.len() > MAX_STREAM_MATCH_GATEWAYS {
            return Err(format!(
                "gateways must contain at most {MAX_STREAM_MATCH_GATEWAYS} entries"
            ));
        }
        let source_subnets = compile_cidr_list(&self.source_subnets, "source_subnets")?;
        let destination_subnets =
            compile_cidr_list(&self.destination_subnets, "destination_subnets")?;
        for (index, (key, value)) in self.source_labels.iter().enumerate() {
            if !valid_kubernetes_label_key(key) {
                return Err(format!(
                    "source_labels entry {index} has an invalid Kubernetes label key"
                ));
            }
            if !valid_kubernetes_label_value(value) {
                return Err(format!(
                    "source_labels entry {index} has an invalid Kubernetes label value"
                ));
            }
        }
        if let Some(ns) = self.source_namespace.as_deref() {
            validate_kubernetes_namespace(ns).map_err(|e| format!("source_namespace: {e}"))?;
        }
        for (index, gateway) in self.gateways.iter().enumerate() {
            validate_canonical_gateway_ref(gateway)
                .map_err(|e| format!("gateways[{index}]: {e}"))?;
        }
        Ok(CompiledStreamMatchArm {
            source_labels: self.source_labels.clone(),
            source_namespace: self.source_namespace.clone(),
            source_subnets,
            destination_subnets,
            gateways: self.gateways.clone(),
            requires_source_labels: !self.source_labels.is_empty(),
            requires_source_namespace: self.source_namespace.is_some(),
            requires_source_ip: !self.source_subnets.is_empty(),
            requires_destination_ip: !self.destination_subnets.is_empty(),
            requires_gateway: !self.gateways.is_empty(),
        })
    }
}

fn compile_cidr_list(entries: &[String], field: &str) -> Result<CidrSet, String> {
    if entries.is_empty() {
        return Ok(CidrSet::default());
    }
    // Join with commas so we reuse the shared strict parser (IPv4-mapped
    // folding included). Reject empty segments explicitly for field diagnostics.
    for (i, entry) in entries.iter().enumerate() {
        if entry.trim().is_empty() {
            return Err(format!("{field}[{i}] must be a non-empty CIDR or IP"));
        }
        if entry.len() > MAX_STREAM_MATCH_CIDR_LENGTH {
            return Err(format!(
                "{field}[{i}] must be at most {MAX_STREAM_MATCH_CIDR_LENGTH} characters"
            ));
        }
    }
    CidrSet::parse_strict(&entries.join(","))
        .map_err(|_| format!("{field} contains an invalid CIDR or IP entry"))
}

/// Hot-path matcher compiled at config load / normalize time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledStreamMatch {
    arms: Vec<CompiledStreamMatchArm>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledStreamMatchArm {
    source_labels: BTreeMap<String, String>,
    source_namespace: Option<String>,
    source_subnets: CidrSet,
    destination_subnets: CidrSet,
    gateways: Vec<String>,
    requires_source_labels: bool,
    requires_source_namespace: bool,
    requires_source_ip: bool,
    requires_destination_ip: bool,
    requires_gateway: bool,
}

impl CompiledStreamMatch {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.arms.is_empty()
    }

    /// Evaluate OR-across-arms against trustworthy connection evidence.
    ///
    /// Returns `true` when there are no arms (unconstrained) or when any arm
    /// matches. Missing evidence required by an arm causes that arm to fail;
    /// it never succeeds by absence.
    #[inline]
    pub fn matches(&self, evidence: &StreamMatchEvidence<'_>) -> bool {
        if self.arms.is_empty() {
            return true;
        }
        self.arms.iter().any(|arm| arm.matches(evidence))
    }
}

/// The candidates of one shared-port TCP listener, with the routing facts
/// derived from them for the current configuration.
///
/// The facts depend only on the listener's fixed candidate list and on the
/// configuration, so they are derived once per configuration rather than once
/// per connection. Each connection still asks for the facts of the epoch it was
/// admitted under and never sees another configuration's.
pub struct SharedStreamCohort {
    listener: NamespacedResourceId,
    candidates: Vec<NamespacedResourceId>,
    /// Facts of the newest configuration asked for.
    newest: ArcSwapOption<CompiledStreamCohort>,
    /// Serializes derivation, and holds the facts of replaced configurations
    /// for connections that were admitted under one and select only now, for
    /// example after a slow PROXY header.
    replaced: Mutex<Vec<Arc<CompiledStreamCohort>>>,
}

/// Replaced configurations a [`SharedStreamCohort`] keeps facts for. The wait
/// between admission and selection is short, so only a burst of reloads can
/// exceed this; connections of a still older configuration derive their own.
const MAX_REPLACED_COHORTS: usize = 4;

impl SharedStreamCohort {
    /// `listener` is the proxy the listener was opened for. `candidates` are
    /// the proxies that share its port, in rule order.
    pub fn new(listener: NamespacedResourceId, candidates: Vec<NamespacedResourceId>) -> Self {
        Self {
            listener,
            candidates,
            newest: ArcSwapOption::empty(),
            replaced: Mutex::new(Vec::new()),
        }
    }

    /// The facts for the configuration `epoch` publishes.
    ///
    /// Drop them once the proxy is selected: a relay can outlive many
    /// configurations.
    pub fn for_epoch(&self, epoch: &RequestEpoch) -> Arc<CompiledStreamCohort> {
        if let Some(newest) = self.newest_for(epoch) {
            return newest;
        }
        let mut replaced = match self.replaced.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Another connection may have derived them while this one waited.
        if let Some(newest) = self.newest_for(epoch) {
            return newest;
        }
        if let Some(older) = replaced.iter().find(|compiled| compiled.is_for(epoch)) {
            return Arc::clone(older);
        }
        let compiled = Arc::new(CompiledStreamCohort::compile(
            &self.listener,
            &self.candidates,
            epoch,
        ));
        // `newest` is stored only here, under the lock, so it never goes back
        // to an older configuration.
        let newest = self.newest.load_full();
        let retired = match newest {
            Some(newest) if newest.config_generation > compiled.config_generation => {
                Some(Arc::clone(&compiled))
            }
            newest => {
                self.newest.store(Some(Arc::clone(&compiled)));
                newest
            }
        };
        replaced.extend(retired);
        replaced.retain(|compiled| compiled.config.strong_count() > 0);
        replaced.sort_by_key(|compiled| std::cmp::Reverse(compiled.config_generation));
        replaced.truncate(MAX_REPLACED_COHORTS);
        compiled
    }

    fn newest_for(&self, epoch: &RequestEpoch) -> Option<Arc<CompiledStreamCohort>> {
        let newest = self.newest.load();
        newest
            .as_ref()
            .filter(|compiled| compiled.is_for(epoch))
            .cloned()
    }
}

/// Routing facts of one [`SharedStreamCohort`] under one configuration.
///
/// Proxies are held as indexes into that configuration's proxy list, always in
/// candidate order. A candidate the configuration no longer holds is absent.
pub struct CompiledStreamCohort {
    /// The configuration the indexes point into. `Weak`, so an idle listener
    /// does not keep a replaced configuration alive, while the allocation it
    /// still pins cannot be reused for another configuration.
    config: Weak<GatewayConfig>,
    config_generation: u64,
    uses_sni: bool,
    terminates_tls: bool,
    /// A candidate has a matcher that did not compile. The whole group is
    /// refused.
    refuses_all: bool,
    /// Every candidate carries a matcher, so the list itself is ordered.
    ordered: bool,
    proxies: Vec<usize>,
    /// Filled only for SNI selection by host tier.
    tiers: SniTiers,
}

/// Candidates by the tier their `hosts` can match an SNI name in.
#[derive(Default)]
struct SniTiers {
    exact: HashMap<String, Vec<usize>>,
    wildcard: Vec<usize>,
    catch_all: Vec<usize>,
}

impl CompiledStreamCohort {
    fn compile(
        listener: &NamespacedResourceId,
        candidates: &[NamespacedResourceId],
        epoch: &RequestEpoch,
    ) -> Self {
        let config = &epoch.config;
        let proxies: Vec<usize> = candidates
            .iter()
            .filter_map(|id| epoch.proxy_index_by_namespaced_id(&id.namespace, &id.id))
            .collect();
        let candidate_proxies: Vec<&Proxy> = proxies
            .iter()
            .map(|index| &config.proxies[*index])
            .collect();
        // The listener's own proxy speaks for its port too, also after an edit
        // took it out of the group.
        let listener_proxy = epoch.proxy_by_namespaced_id(&listener.namespace, &listener.id);

        let uses_sni = listener_proxy
            .into_iter()
            .chain(candidate_proxies.iter().copied())
            .any(uses_sni_routing);
        let terminates_tls = listener_proxy
            .into_iter()
            .chain(candidate_proxies.iter().copied())
            .any(|proxy| proxy.frontend_tls && !proxy.passthrough);
        let refuses_all = candidate_proxies
            .iter()
            .any(|proxy| has_stream_match(proxy) && proxy.compiled_stream_match.is_none());
        // VirtualService TLS candidates always carry a non-empty matcher (at
        // minimum their effective gateway selector). For those candidates the
        // route list itself is ordered: the first rule whose SNI AND L4
        // predicates match wins. Generic passthrough proxies without an L4
        // matcher retain Ferrum's historical exact > wildcard > catch-all SNI
        // tiers.
        let ordered = proxies.len() == candidates.len()
            && candidate_proxies.iter().copied().all(has_stream_match);

        let mut tiers = SniTiers::default();
        if uses_sni && !ordered && !refuses_all {
            for (index, proxy) in proxies.iter().zip(&candidate_proxies) {
                let hosts = &proxy.hosts;
                if hosts.is_empty() {
                    tiers.catch_all.push(*index);
                }
                if hosts.iter().any(|host| host.starts_with("*.")) {
                    tiers.wildcard.push(*index);
                }
                for host in hosts {
                    tiers.exact.entry(host.clone()).or_default().push(*index);
                }
            }
        }
        Self {
            config: Arc::downgrade(config),
            config_generation: epoch.config_generation,
            uses_sni,
            terminates_tls,
            refuses_all,
            ordered,
            proxies,
            tiers,
        }
    }

    fn is_for(&self, epoch: &RequestEpoch) -> bool {
        std::ptr::eq(self.config.as_ptr(), Arc::as_ptr(&epoch.config))
    }

    /// Whether the listener is an opaque-TLS SNI group rather than an L4
    /// `stream_match` group.
    #[inline]
    pub fn uses_sni(&self) -> bool {
        self.uses_sni
    }

    /// Whether any proxy on the port terminates frontend TLS.
    #[inline]
    pub fn terminates_tls(&self) -> bool {
        self.terminates_tls
    }

    /// Select the proxy for one connection, by SNI when the group
    /// [uses it](Self::uses_sni) and by stream_match evidence in any case.
    ///
    /// A candidate with no configured matcher is unconstrained; a
    /// configured-but-uncompiled matcher fails the whole group closed.
    /// `epoch` must be the one these facts were asked for; any other selects
    /// nothing.
    pub fn select<'e>(
        &self,
        sni: Option<&str>,
        evidence: &StreamMatchEvidence<'_>,
        epoch: &'e RequestEpoch,
    ) -> Option<&'e Proxy> {
        if self.refuses_all || !self.is_for(epoch) {
            return None;
        }
        let matches_evidence = |proxy: &Proxy| {
            proxy
                .compiled_stream_match
                .as_ref()
                .is_none_or(|matcher| matcher.matches(evidence))
        };
        if !self.uses_sni {
            // Istio first-match-wins.
            return first_accepted(epoch, &self.proxies, matches_evidence);
        }
        if self.ordered {
            return first_accepted(epoch, &self.proxies, |proxy| {
                matches_evidence(proxy) && proxy_matches_sni(proxy, sni)
            });
        }
        // Exact, then wildcard, then catch-all, each among the candidates that
        // also satisfy stream_match.
        sni.and_then(|hostname| {
            self.tiers
                .exact
                .get(hostname)
                .and_then(|exact| first_accepted(epoch, exact, matches_evidence))
                .or_else(|| {
                    first_accepted(epoch, &self.tiers.wildcard, |proxy| {
                        matches_evidence(proxy) && proxy_matches_sni(proxy, sni)
                    })
                })
        })
        .or_else(|| first_accepted(epoch, &self.tiers.catch_all, matches_evidence))
    }
}

/// The first of `indexes` into `epoch`'s proxies that `accepts` takes.
fn first_accepted<'e>(
    epoch: &'e RequestEpoch,
    indexes: &[usize],
    accepts: impl Fn(&Proxy) -> bool,
) -> Option<&'e Proxy> {
    indexes
        .iter()
        .filter_map(|index| epoch.config.proxies.get(*index))
        .find(|proxy| accepts(proxy))
}

/// Whether this shared-port candidate makes its listener an opaque-TLS SNI
/// group rather than an L4 `stream_match` group.
///
/// An `__l4_{port}` group is only built on a port that carries no passthrough
/// candidate and no candidate declaring `hosts` — either would have promoted
/// the port to `__sni_{port}` during reconcile — so this predicate recovers the
/// grouping decision from the candidate set without extra listener plumbing.
#[inline]
fn uses_sni_routing(proxy: &Proxy) -> bool {
    proxy.passthrough || !proxy.hosts.is_empty()
}

fn has_stream_match(proxy: &Proxy) -> bool {
    proxy
        .stream_match
        .as_ref()
        .is_some_and(|criteria| !criteria.is_empty())
}

#[inline]
fn proxy_matches_sni(proxy: &Proxy, sni: Option<&str>) -> bool {
    if proxy.hosts.is_empty() {
        return true;
    }
    let Some(hostname) = sni else {
        return false;
    };
    proxy
        .hosts
        .iter()
        .any(|host| host == hostname || crate::config::types::wildcard_matches(host, hostname))
}

impl CompiledStreamMatchArm {
    fn matches(&self, evidence: &StreamMatchEvidence<'_>) -> bool {
        if self.requires_source_labels {
            let Some(labels) = evidence.source_labels else {
                return false;
            };
            if !self
                .source_labels
                .iter()
                .all(|(k, v)| labels.get(k.as_str()) == Some(v.as_str()))
            {
                return false;
            }
        }
        if self.requires_source_namespace {
            let Some(expected) = self.source_namespace.as_deref() else {
                return false;
            };
            let Some(actual) = evidence.source_namespace else {
                return false;
            };
            if actual != expected {
                return false;
            }
        }
        if self.requires_source_ip {
            let Some(ip) = evidence.source_ip else {
                return false;
            };
            if !self.source_subnets.contains(&ip) {
                return false;
            }
        }
        if self.requires_destination_ip {
            let Some(ip) = evidence.destination_ip else {
                return false;
            };
            if !self.destination_subnets.contains(&ip) {
                return false;
            }
        }
        if self.requires_gateway {
            let Some(binding) = evidence.trusted_gateway_ref else {
                return false;
            };
            if !self
                .gateways
                .iter()
                .any(|g| gateway_names_equal(g, binding))
            {
                return false;
            }
        }
        true
    }
}

/// Trustworthy connection / workload evidence for L4 match evaluation.
///
/// All fields are optional; predicates that need a missing field deny.
///
/// Manual [`Debug`]: `&dyn SourceLabelLookup` is not `Debug`, and deriving
/// would force an object-safe `Debug` supertrait on every label map.
#[derive(Clone, Copy, Default)]
pub struct StreamMatchEvidence<'a> {
    /// Authoritative client IP after the trusted PROXY boundary (or direct
    /// socket peer without PROXY protocol). Never from client headers.
    pub source_ip: Option<IpAddr>,
    /// Original destination IP (`SO_ORIGINAL_DST` / capture metadata).
    pub destination_ip: Option<IpAddr>,
    /// Source workload namespace. Sidecar mesh selectors are materialized from
    /// the authoritative local workload before the hot path; remaining runtime
    /// selectors derive this from exact authenticated workload evidence.
    pub source_namespace: Option<&'a str>,
    /// Source workload labels from the mesh slice / local workload inventory.
    pub source_labels: Option<&'a dyn SourceLabelLookup>,
    /// Listener-configured gateway binding (`mesh` or `namespace/name`).
    /// Never inferred from untrusted wire data.
    pub trusted_gateway_ref: Option<&'a str>,
}

impl std::fmt::Debug for StreamMatchEvidence<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamMatchEvidence")
            .field("source_ip", &self.source_ip)
            .field("destination_ip", &self.destination_ip)
            .field("source_namespace", &self.source_namespace)
            .field(
                "source_labels",
                &self.source_labels.map(|_| "<SourceLabelLookup>"),
            )
            .field("trusted_gateway_ref", &self.trusted_gateway_ref)
            .finish()
    }
}

/// Label lookup used by `sourceLabels` matching without forcing a concrete map
/// type on the hot path.
pub trait SourceLabelLookup {
    fn get(&self, key: &str) -> Option<&str>;
}

impl SourceLabelLookup for BTreeMap<String, String> {
    #[inline]
    fn get(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl SourceLabelLookup for std::collections::HashMap<String, String> {
    #[inline]
    fn get(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

/// Resolve source-label evidence without borrowing labels from an arbitrary
/// same-service-account workload.
///
/// An exact NodeWaypoint policy scope wins because it was derived from the
/// eBPF-resolved pod UID in the same slice generation as the authenticated
/// identity. Otherwise a canonical source IP narrows same-SPIFFE workloads by
/// their declared addresses. If ambiguity remains, labels are usable only when
/// every remaining candidate has an identical label map; divergent replicas
/// fail closed.
pub fn trustworthy_source_labels<'a>(
    workloads: &'a [crate::modes::mesh::config::Workload],
    peer_spiffe: &str,
    source_ip: Option<IpAddr>,
    exact_node_waypoint_scope: Option<&'a crate::modes::mesh::runtime::PolicyScopeCache>,
) -> Option<&'a std::collections::HashMap<String, String>> {
    if let Some(scope) = exact_node_waypoint_scope {
        return (scope.spiffe_id.as_str() == peer_spiffe).then_some(&scope.labels);
    }

    let canonical_source_ip = source_ip.map(crate::util::client_identity::canonical_ip);
    if let Some(source_ip) = canonical_source_ip {
        let by_address = workloads.iter().filter(|workload| {
            workload.spiffe_id.as_str() == peer_spiffe
                && workload.addresses.iter().any(|address| {
                    parse_workload_ip(address).is_some_and(|candidate| candidate == source_ip)
                })
        });
        if let Some(labels) = identical_candidate_labels(by_address) {
            return Some(labels);
        }
    }

    // The authenticated SPIFFE ID is trustworthy but may identify several
    // replicas. Ambiguity is harmless only when every such workload proves the
    // exact same labels; otherwise sourceLabels must deny.
    identical_candidate_labels(
        workloads
            .iter()
            .filter(|workload| workload.spiffe_id.as_str() == peer_spiffe),
    )
}

fn identical_candidate_labels<'a>(
    mut candidates: impl Iterator<Item = &'a crate::modes::mesh::config::Workload>,
) -> Option<&'a std::collections::HashMap<String, String>> {
    let first = candidates.next()?;
    candidates
        .all(|candidate| candidate.selector.labels == first.selector.labels)
        .then_some(&first.selector.labels)
}

fn parse_workload_ip(address: &str) -> Option<IpAddr> {
    let trimmed = address.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<IpAddr>()
        .ok()
        .map(crate::util::client_identity::canonical_ip)
}

/// Compare Istio gateway name spellings. `mesh` is exact. Named gateways compare
/// as canonical `namespace/name` (case-sensitive, already normalized at parse).
#[inline]
pub fn gateway_names_equal(configured: &str, binding: &str) -> bool {
    configured == binding
}

/// Canonicalize an Istio gateway reference relative to the VirtualService
/// namespace. Accepts `mesh`, `name` (→ `{vs_namespace}/name`), or `ns/name`.
pub fn canonicalize_gateway_name(raw: &str, vs_namespace: &str) -> Result<String, String> {
    if raw.len() > MAX_STREAM_MATCH_GATEWAY_LENGTH {
        return Err(format!(
            "gateway name must be at most {MAX_STREAM_MATCH_GATEWAY_LENGTH} characters"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("gateway name must not be empty".to_string());
    }
    if trimmed != raw {
        return Err("gateway name must not contain surrounding whitespace".to_string());
    }
    if trimmed == MESH_GATEWAY_TOKEN {
        return Ok(MESH_GATEWAY_TOKEN.to_string());
    }
    if let Some((ns, name)) = trimmed.split_once('/') {
        if ns.is_empty() || name.is_empty() || name.contains('/') {
            return Err("gateway must be 'mesh', '<name>', or '<namespace>/<name>'".to_string());
        }
        validate_kubernetes_namespace(ns).map_err(|e| format!("gateway namespace: {e}"))?;
        validate_gateway_name_segment(name)?;
        Ok(format!("{ns}/{name}"))
    } else {
        validate_gateway_name_segment(trimmed)?;
        validate_kubernetes_namespace(vs_namespace)
            .map_err(|e| format!("VirtualService namespace for gateway qualification: {e}"))?;
        Ok(format!("{vs_namespace}/{trimmed}"))
    }
}

/// Validate the exact process/listener gateway binding accepted from
/// `FERRUM_STREAM_GATEWAY_REF`. Unlike VirtualService translation, a short
/// gateway name has no trustworthy namespace context and is therefore rejected.
pub fn validate_canonical_gateway_ref(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_STREAM_MATCH_GATEWAY_LENGTH {
        return Err(format!(
            "gateway reference must be at most {MAX_STREAM_MATCH_GATEWAY_LENGTH} characters"
        ));
    }
    if raw == MESH_GATEWAY_TOKEN {
        return Ok(());
    }
    if raw.trim() != raw {
        return Err("gateway reference must not contain surrounding whitespace".to_string());
    }
    let Some((namespace, name)) = raw.split_once('/') else {
        return Err(
            "gateway reference must be 'mesh' or canonical '<namespace>/<name>'".to_string(),
        );
    };
    if namespace.is_empty() || name.is_empty() || name.contains('/') {
        return Err(
            "gateway reference must be 'mesh' or canonical '<namespace>/<name>'".to_string(),
        );
    }
    validate_kubernetes_namespace(namespace).map_err(|e| format!("gateway namespace: {e}"))?;
    validate_gateway_name_segment(name)
}

/// Validate a Kubernetes namespace (DNS-1123 label, 1-63 bytes).
pub fn validate_kubernetes_namespace(namespace: &str) -> Result<(), String> {
    validate_gateway_name_segment(namespace)
        .map_err(|_| "namespace must be a lowercase DNS-1123 label (1-63 chars)".to_string())
}

fn validate_gateway_name_segment(name: &str) -> Result<(), String> {
    // Istio Gateway metadata.name is a DNS-1123 label.
    if name.is_empty() || name.len() > 63 {
        return Err("gateway name must be a DNS-1123 label (1-63 chars)".to_string());
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err("gateway name must start and end with alphanumeric".to_string());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err("gateway name must be a lowercase DNS-1123 label".to_string());
    }
    Ok(())
}

/// Validate a Kubernetes label key (optional prefix `/` name).
pub fn valid_kubernetes_label_key(value: &str) -> bool {
    let (prefix, name) = match value.split_once('/') {
        Some((prefix, name)) => (Some(prefix), name),
        None => (None, value),
    };
    if !valid_kubernetes_label_name(name) {
        return false;
    }
    prefix.is_none_or(valid_kubernetes_dns_subdomain)
}

/// Validate a Kubernetes label value (empty is allowed).
pub fn valid_kubernetes_label_value(value: &str) -> bool {
    value.is_empty() || valid_kubernetes_label_name(value)
}

fn valid_kubernetes_dns_subdomain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
        })
}

fn valid_kubernetes_label_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && value
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && value
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
}

/// Extract the source namespace from a peer SPIFFE ID string when present.
pub fn source_namespace_from_spiffe(spiffe: &str) -> Option<String> {
    let id = SpiffeId::new(spiffe).ok()?;
    let (namespace, _) = id.kubernetes_identity()?;
    validate_kubernetes_namespace(namespace).ok()?;
    Some(namespace.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    fn evidence_ip(ip: &str) -> IpAddr {
        ip.parse().unwrap()
    }

    #[test]
    fn empty_criteria_matches() {
        let compiled = StreamMatchCriteria::default().compile().unwrap();
        assert!(compiled.matches(&StreamMatchEvidence::default()));
    }

    #[test]
    fn source_namespace_denies_when_missing() {
        let criteria = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                source_namespace: Some("prod".into()),
                ..Default::default()
            }],
        };
        let compiled = criteria.compile().unwrap();
        assert!(!compiled.matches(&StreamMatchEvidence::default()));
        assert!(compiled.matches(&StreamMatchEvidence {
            source_namespace: Some("prod"),
            ..Default::default()
        }));
        assert!(!compiled.matches(&StreamMatchEvidence {
            source_namespace: Some("other"),
            ..Default::default()
        }));
    }

    #[test]
    fn source_labels_require_evidence() {
        let mut labels = BTreeMap::new();
        labels.insert("app".into(), "billing".into());
        let criteria = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                source_labels: labels.clone(),
                ..Default::default()
            }],
        };
        let compiled = criteria.compile().unwrap();
        assert!(!compiled.matches(&StreamMatchEvidence::default()));
        assert!(compiled.matches(&StreamMatchEvidence {
            source_labels: Some(&labels),
            ..Default::default()
        }));
        let mut other = BTreeMap::new();
        other.insert("app".into(), "other".into());
        assert!(!compiled.matches(&StreamMatchEvidence {
            source_labels: Some(&other),
            ..Default::default()
        }));
    }

    #[test]
    fn source_and_destination_subnets() {
        let criteria = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                source_subnets: vec!["10.0.0.0/8".into()],
                destination_subnets: vec!["192.168.1.0/24".into()],
                ..Default::default()
            }],
        };
        let compiled = criteria.compile().unwrap();
        assert!(!compiled.matches(&StreamMatchEvidence {
            source_ip: Some(evidence_ip("10.1.2.3")),
            ..Default::default()
        }));
        assert!(compiled.matches(&StreamMatchEvidence {
            source_ip: Some(evidence_ip("10.1.2.3")),
            destination_ip: Some(evidence_ip("192.168.1.50")),
            ..Default::default()
        }));
        assert!(!compiled.matches(&StreamMatchEvidence {
            source_ip: Some(evidence_ip("10.1.2.3")),
            destination_ip: Some(evidence_ip("10.0.0.1")),
            ..Default::default()
        }));
    }

    #[test]
    fn gateways_mesh_vs_named() {
        let criteria = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                gateways: vec!["mesh".into()],
                ..Default::default()
            }],
        };
        let compiled = criteria.compile().unwrap();
        assert!(!compiled.matches(&StreamMatchEvidence::default()));
        assert!(compiled.matches(&StreamMatchEvidence {
            trusted_gateway_ref: Some("mesh"),
            ..Default::default()
        }));
        assert!(!compiled.matches(&StreamMatchEvidence {
            trusted_gateway_ref: Some("istio-system/ingress"),
            ..Default::default()
        }));
    }

    #[test]
    fn or_across_arms() {
        let criteria = StreamMatchCriteria {
            arms: vec![
                StreamMatchArm {
                    source_namespace: Some("a".into()),
                    ..Default::default()
                },
                StreamMatchArm {
                    source_namespace: Some("b".into()),
                    ..Default::default()
                },
            ],
        };
        let compiled = criteria.compile().unwrap();
        assert!(compiled.matches(&StreamMatchEvidence {
            source_namespace: Some("b"),
            ..Default::default()
        }));
    }

    #[test]
    fn canonicalize_gateway_qualifies_short_name() {
        assert_eq!(
            canonicalize_gateway_name("ingress", "default").unwrap(),
            "default/ingress"
        );
        assert_eq!(
            canonicalize_gateway_name("istio-system/ingress", "default").unwrap(),
            "istio-system/ingress"
        );
        assert_eq!(
            canonicalize_gateway_name("mesh", "default").unwrap(),
            "mesh"
        );
        assert!(canonicalize_gateway_name(" ingress", "default").is_err());
        assert!(canonicalize_gateway_name("ingress ", "default").is_err());
    }

    #[test]
    fn rejects_bad_cidr_at_compile() {
        let criteria = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                source_subnets: vec!["not-a-cidr".into()],
                ..Default::default()
            }],
        };
        assert!(criteria.compile().is_err());
    }

    #[test]
    fn source_namespace_from_spiffe_path() {
        assert_eq!(
            source_namespace_from_spiffe("spiffe://cluster.local/ns/prod/sa/web").as_deref(),
            Some("prod")
        );
        assert_eq!(source_namespace_from_spiffe("not-spiffe"), None);
    }

    #[test]
    fn label_key_validation() {
        assert!(valid_kubernetes_label_key("app"));
        assert!(valid_kubernetes_label_key("example.com/app"));
        assert!(!valid_kubernetes_label_key(""));
        assert!(!valid_kubernetes_label_key("/app"));
        assert!(valid_kubernetes_label_value("billing"));
        assert!(valid_kubernetes_label_value(""));
    }

    #[test]
    fn and_within_arm() {
        let mut labels = BTreeMap::new();
        labels.insert("app".into(), "billing".into());
        let criteria = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                source_labels: labels.clone(),
                source_namespace: Some("prod".into()),
                source_subnets: vec!["10.0.0.0/8".into()],
                ..Default::default()
            }],
        };
        let compiled = criteria.compile().unwrap();
        assert!(!compiled.matches(&StreamMatchEvidence {
            source_labels: Some(&labels),
            source_namespace: Some("prod"),
            ..Default::default()
        }));
        assert!(compiled.matches(&StreamMatchEvidence {
            source_labels: Some(&labels),
            source_namespace: Some("prod"),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            ..Default::default()
        }));
    }
}
