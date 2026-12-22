//! The data plane's route checks, applied to the translated snapshot before it
//! can leave the controller (issue #8052).
//!
//! Every ConfigSync data plane checks its namespace's view of a snapshot
//! (`grpc::dp_client`: node-independent field validation, hosts, unique
//! resource IDs, regex and encoded listen paths,
//! `validate_unique_listen_paths`, `validate_stream_proxies`, ...) and refuses
//! the WHOLE snapshot when one fails: it keeps its last accepted configuration
//! and applies no later change to that namespace. The translator's own
//! arbitration (Gateway API route conflicts, VirtualService id claims) covers
//! the shapes it models. This pass is the structural guarantee for the
//! route-table part: it runs those exact checks over each namespace's
//! translated proxies, so a translation they reject is never published.
//!
//! A rejected namespace is resolved per route-owning object. Proxies no route
//! object owns (a GAMMA Service proxy, say) are kept. Owning objects (Istio
//! VirtualServices and Gateway API routes) are admitted in one conflict order
//! across all failing namespaces: oldest `creationTimestamp`, then
//! `{namespace}/{name}`, then kind. A VirtualService that serves in a failing
//! namespace other than its own (through a gateway of that namespace) comes
//! after every owner that does not, whatever its age, so it never displaces a
//! route of the namespace it reaches into. Each object whose proxies make a
//! namespace fail on top of the earlier admitted ones is refused as a whole with
//! `invalid_resource`. The translation loop
//! (`translate_k8s_objects_collecting_skips`) then retranslates once without
//! every refused object, so a refusal is atomic, independent of object order,
//! and visible in status: `FerrumAccepted=False` on a VirtualService,
//! `Accepted=False` on a Gateway API route. Among the others, a newer object
//! never displaces an older one's routes.
//!
//! Several Gateway API routes can merge into one proxy, which carries the id and
//! the fields of only one of them. Where such a proxy is invalid in itself, that
//! route is refused together with the merged routes whose own proxy would have
//! been invalid too, instead of one of them in each pass. A conflict never gets
//! here with a merged proxy: one that overlaps another proxy on a host and path
//! is withdrawn before
//! ([`super::gateway_api::refuse_overlapping_route_table_proxies`]).
//!
//! The ids the translator generates embed object names, so they are part of
//! those checks: a proxy, upstream or plugin config id no data plane accepts
//! refuses the object that owns it. The translator keeps every id within its
//! limit (`digest_bound_resource_id`), so this only fires on a translator bug.
//!
//! Performance: every namespace is normalized and validated once up front.
//! Healthy namespaces finish in that single pass. Failing namespaces compute
//! per-proxy, node-independent field validity once per proxy, arbitrate owners
//! in conflict order using an incremental index equivalent to the data plane's
//! cross-proxy validators (proxy IDs, listen-path/host buckets with the
//! producer-GAMMA/private-VirtualService exemption, host-only buckets, and
//! stream-port groups), and verify the final admitted table once with the full
//! validators at the end.

use std::cmp::Ordering;
#[cfg(feature = "test-support")]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::config::db_backend::NamespacedResourceId;
use crate::config::types::{
    BackendScheme, DispatchKind, GatewayConfig, Proxy, validate_resource_id,
};
use crate::modes::mesh::config::{
    MeshConfig, MeshVirtualServiceHttpRoutes, export_to_is_namespace_private,
    gamma_binding_service_key, is_gamma_http_route_proxy_id,
};
use crate::modes::mesh::service_waypoint_l7::is_service_waypoint_l7_route_id;
use crate::time_compat::UtcTimestamp;

use super::gateway_api::{compare_creation_timestamps, parse_k8s_timestamp};
use super::refusals::ObjectRefusal;
use super::{
    DispatchProxyContribution, K8sAccumulator, K8sObject, K8sResourceKey, invalid_resource,
    namespaced_resource_key,
};

/// Test-only counters observing admission work in one thread.
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteTableAdmissionStats {
    /// Calls to full-namespace validation (initial scan + final verification).
    pub full_namespace_validations: usize,
    /// Total `Proxy` structs cloned by route-table admission.
    pub proxy_clones: usize,
    /// Total per-proxy field validations executed by route-table admission.
    pub single_proxy_field_validations: usize,
    /// Admitted owners compared with a refused candidate to name the one it
    /// conflicts with on a stream port.
    pub stream_port_conflict_owner_checks: usize,
}

#[cfg(feature = "test-support")]
thread_local! {
    static ADMISSION_STATS: std::cell::Cell<Option<RouteTableAdmissionStats>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(feature = "test-support")]
struct AdmissionStatsGuard {
    previous: Option<RouteTableAdmissionStats>,
}

#[cfg(feature = "test-support")]
impl Drop for AdmissionStatsGuard {
    fn drop(&mut self) {
        ADMISSION_STATS.with(|cell| cell.set(self.previous));
    }
}

/// Run `f` while collecting [`RouteTableAdmissionStats`] on the current thread.
#[cfg(feature = "test-support")]
pub fn with_route_table_admission_stats<T>(f: impl FnOnce() -> T) -> (T, RouteTableAdmissionStats) {
    let previous =
        ADMISSION_STATS.with(|cell| cell.replace(Some(RouteTableAdmissionStats::default())));
    let _guard = AdmissionStatsGuard { previous };
    let result = f();
    let stats = ADMISSION_STATS.with(|cell| cell.get().unwrap_or_default());
    (result, stats)
}

#[cfg(feature = "test-support")]
fn record_full_namespace_validation() {
    ADMISSION_STATS.with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.full_namespace_validations += 1;
            cell.set(Some(stats));
        }
    });
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_full_namespace_validation() {}

#[cfg(feature = "test-support")]
fn record_proxy_clones(count: usize) {
    ADMISSION_STATS.with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.proxy_clones += count;
            cell.set(Some(stats));
        }
    });
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_proxy_clones(_count: usize) {}

#[cfg(feature = "test-support")]
fn record_single_proxy_field_validations(count: usize) {
    ADMISSION_STATS.with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.single_proxy_field_validations += count;
            cell.set(Some(stats));
        }
    });
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_single_proxy_field_validations(_count: usize) {}

#[cfg(feature = "test-support")]
fn record_stream_port_conflict_owner_check() {
    ADMISSION_STATS.with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.stream_port_conflict_owner_checks += 1;
            cell.set(Some(stats));
        }
    });
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_stream_port_conflict_owner_check() {}

/// Who owns an already-admitted proxy that a candidate conflicts with.
///
/// Ordering matches diagnostic priority: `Unowned` is reported ahead of any
/// admitted route owner, and an older admitted owner is reported ahead of a
/// newer one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ConflictOwner {
    Unowned,
    Owner(usize),
}

fn record_min_owner(slot: &mut Option<ConflictOwner>, owner: ConflictOwner) {
    match slot {
        Some(current) if *current <= owner => {}
        _ => *slot = Some(owner),
    }
}

/// Strict dot-separated suffixes of `host` (for `"a.b.example.com"`:
/// `"b.example.com"`, `"example.com"`, `"com"`).
pub(super) fn dot_ancestors(host: &str) -> impl Iterator<Item = &str> {
    let mut rest = host;
    std::iter::from_fn(move || {
        let dot = rest.find('.')?;
        let next = &rest[dot + 1..];
        rest = next;
        (!next.is_empty()).then_some(next)
    })
}

/// What every route contributes to each Gateway API route proxy that serves it,
/// the route the proxy's id belongs to included.
type MergedRoutes =
    HashMap<NamespacedResourceId, HashMap<K8sResourceKey, DispatchProxyContribution>>;

/// One route-owning object and the indices of the normalized proxies it
/// materialized in each failing namespace, with the invalid ones it merged into.
struct OwnedRoutes<'a> {
    object: &'a K8sObject,
    created: Option<UtcTimestamp>,
    proxies: BTreeMap<&'a str, Vec<usize>>,
    /// Why a claim that merged into one of `proxies` is invalid in itself.
    merged_claim_error: Option<&'a str>,
}

impl OwnedRoutes<'_> {
    fn reaches_another_namespace(&self) -> bool {
        virtual_service_reaches_another_namespace(self.object, self.proxies.keys().copied())
    }

    fn conflict_order(&self, other: &Self) -> Ordering {
        self.reaches_another_namespace()
            .cmp(&other.reaches_another_namespace())
            .then_with(|| compare_creation_timestamps(&self.created, &other.created))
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

/// Whether a VirtualService materialized a route in one of `namespaces` that is
/// not its own. Only a named gateway of that namespace takes it there.
///
/// Gateway API routes are left out: a Gateway's listener lists the namespaces
/// it accepts routes from, so a route in another namespace is there by that
/// namespace's own choice.
fn virtual_service_reaches_another_namespace<'n>(
    object: &K8sObject,
    mut namespaces: impl Iterator<Item = &'n str>,
) -> bool {
    object.kind == "VirtualService"
        && namespaces.any(|namespace| namespace != object.metadata.namespace)
}

/// The refusal reason naming the admitted owner a candidate conflicts with.
fn owner_conflict_reason(
    candidate_reaches_another_namespace: bool,
    admitted_reaches_another_namespace: bool,
    admitted: &str,
) -> String {
    if candidate_reaches_another_namespace && !admitted_reaches_another_namespace {
        format!(
            "its routes conflict with {admitted}, and a VirtualService that serves in another \
             namespace ranks after the routes that do not"
        )
    } else {
        format!("its routes conflict with the older {admitted}")
    }
}

/// Precomputed producer-GAMMA / namespace-private VirtualService exemption
/// lookup for one namespace, matching
/// [`GatewayConfig::validate_unique_listen_paths_with_cluster_domain`].
struct GammaExemptionTable {
    producer_gamma_expected_fqdn: HashMap<String, String>,
    vs_proxy_all_private: HashMap<String, bool>,
}

impl GammaExemptionTable {
    fn from_mesh(mesh: Option<&MeshConfig>, cluster_domain: &str) -> Self {
        let cluster_domain = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
        let mut producer_gamma_expected_fqdn = HashMap::new();
        let mut vs_proxy_all_private = HashMap::new();
        if let Some(mesh) = mesh {
            for binding in &mesh.virtual_service_http_routes {
                if let Some((svc_ns, svc_name)) = gamma_binding_service_key(&binding.name)
                    && svc_ns == binding.namespace
                    && binding.export_to.iter().any(|t| t == "*")
                {
                    let expected_fqdn = if cluster_domain.is_empty() {
                        format!(
                            "{}.{}.svc",
                            svc_name.to_ascii_lowercase(),
                            svc_ns.to_ascii_lowercase()
                        )
                    } else {
                        format!(
                            "{}.{}.svc.{cluster_domain}",
                            svc_name.to_ascii_lowercase(),
                            svc_ns.to_ascii_lowercase()
                        )
                    };
                    for id in &binding.proxy_ids {
                        if is_gamma_http_route_proxy_id(id) {
                            producer_gamma_expected_fqdn.insert(id.clone(), expected_fqdn.clone());
                        }
                    }
                }
                let is_private =
                    export_to_is_namespace_private(&binding.export_to, &binding.namespace);
                for id in &binding.proxy_ids {
                    if !is_gamma_http_route_proxy_id(id) {
                        vs_proxy_all_private
                            .entry(id.clone())
                            .and_modify(|all_priv| *all_priv &= is_private)
                            .or_insert(is_private);
                    }
                }
            }
        }
        Self {
            producer_gamma_expected_fqdn,
            vs_proxy_all_private,
        }
    }

    fn is_exempt(&self, proxy_a: &Proxy, proxy_b: &Proxy) -> bool {
        let has_exact_fqdn = |hosts: &[String], expected_fqdn: &str| {
            hosts.iter().any(|h| {
                h.trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(expected_fqdn)
            })
        };
        let check = |gamma: &Proxy, vs: &Proxy| -> bool {
            self.producer_gamma_expected_fqdn
                .get(gamma.id.as_str())
                .is_some_and(|expected_fqdn| {
                    self.vs_proxy_all_private.get(vs.id.as_str()) == Some(&true)
                        && has_exact_fqdn(&gamma.hosts, expected_fqdn)
                        && has_exact_fqdn(&vs.hosts, expected_fqdn)
                })
        };
        check(proxy_a, proxy_b) || check(proxy_b, proxy_a)
    }
}

/// Incremental host-overlap index for one `(listen_port, listen_path)` bucket
/// under `ambiguous_path_host_overlap`.
#[derive(Default)]
struct PathBucket {
    first_any: Option<(usize, ConflictOwner)>,
    catch_all: Option<(usize, ConflictOwner)>,
    exact_hosts: HashMap<String, Vec<(usize, ConflictOwner)>>,
    wildcard_exact: HashMap<String, Vec<(usize, ConflictOwner)>>,
    wildcard_descendants: HashMap<String, Vec<(usize, ConflictOwner)>>,
}

impl PathBucket {
    fn push_entry(entries: &mut Vec<(usize, ConflictOwner)>, entry: (usize, ConflictOwner)) {
        if entries.last() != Some(&entry) {
            entries.push(entry);
        }
    }

    fn conflict_owner(
        &self,
        proxy: &Proxy,
        proxies: &[Proxy],
        allow_gamma_exempt: bool,
        gamma: &GammaExemptionTable,
    ) -> Option<ConflictOwner> {
        if proxy.hosts.is_empty() {
            // An empty-hosts proxy never satisfies `has_exact_fqdn`, so it is
            // never GAMMA-exempt and conflicts with every proxy in this bucket.
            return self.first_any.map(|(_, owner)| owner);
        }

        let mut best = self.catch_all.map(|(_, owner)| owner);
        let check_entries = |entries: &[(usize, ConflictOwner)],
                             best: &mut Option<ConflictOwner>| {
            for &(existing_idx, existing_owner) in entries {
                if let Some(current) = *best
                    && existing_owner >= current
                {
                    break;
                }
                if allow_gamma_exempt && gamma.is_exempt(proxy, &proxies[existing_idx]) {
                    continue;
                }
                record_min_owner(best, existing_owner);
                break;
            }
        };

        for host in &proxy.hosts {
            if let Some(suffix) = host.strip_prefix("*.") {
                if let Some(entries) = self.wildcard_exact.get(suffix) {
                    check_entries(entries, &mut best);
                }
                for ancestor in dot_ancestors(suffix) {
                    if let Some(entries) = self.wildcard_exact.get(ancestor) {
                        check_entries(entries, &mut best);
                    }
                }
                if let Some(entries) = self.wildcard_descendants.get(suffix) {
                    check_entries(entries, &mut best);
                }
            } else if let Some(entries) = self.exact_hosts.get(host.as_str()) {
                check_entries(entries, &mut best);
            }
        }
        best
    }

    fn insert(&mut self, proxy_idx: usize, proxy: &Proxy, owner: ConflictOwner) {
        let entry = (proxy_idx, owner);
        if self.first_any.is_none() {
            self.first_any = Some(entry);
        }
        if proxy.hosts.is_empty() {
            if self.catch_all.is_none() {
                self.catch_all = Some(entry);
            }
            return;
        }
        for host in &proxy.hosts {
            if let Some(suffix) = host.strip_prefix("*.") {
                Self::push_entry(
                    self.wildcard_exact.entry(suffix.to_string()).or_default(),
                    entry,
                );
                for ancestor in dot_ancestors(suffix) {
                    Self::push_entry(
                        self.wildcard_descendants
                            .entry(ancestor.to_string())
                            .or_default(),
                        entry,
                    );
                }
            } else {
                Self::push_entry(self.exact_hosts.entry(host.clone()).or_default(), entry);
            }
        }
    }
}

/// Incremental host-overlap index for one `listen_port` host-only bucket
/// (`listen_path: None`) under `hosts_overlap`.
#[derive(Default)]
struct HostOnlyBucket {
    first_any: Option<ConflictOwner>,
    catch_all: Option<ConflictOwner>,
    exact_hosts: HashMap<String, ConflictOwner>,
    exact_ancestors: HashMap<String, ConflictOwner>,
    wildcard_suffixes: HashMap<String, ConflictOwner>,
    wildcard_ancestors: HashMap<String, ConflictOwner>,
}

impl HostOnlyBucket {
    fn insert_min(map: &mut HashMap<String, ConflictOwner>, key: &str, owner: ConflictOwner) {
        if let Some(existing) = map.get_mut(key) {
            if owner < *existing {
                *existing = owner;
            }
        } else {
            map.insert(key.to_string(), owner);
        }
    }

    fn conflict_owner(&self, proxy: &Proxy) -> Option<ConflictOwner> {
        if proxy.hosts.is_empty() {
            return self.first_any;
        }
        let mut best = self.catch_all;
        for host in &proxy.hosts {
            if let Some(suffix) = host.strip_prefix("*.") {
                if let Some(&owner) = self.wildcard_suffixes.get(suffix) {
                    record_min_owner(&mut best, owner);
                }
                if let Some(&owner) = self.wildcard_ancestors.get(suffix) {
                    record_min_owner(&mut best, owner);
                }
                if let Some(&owner) = self.exact_ancestors.get(suffix) {
                    record_min_owner(&mut best, owner);
                }
                for ancestor in dot_ancestors(suffix) {
                    if let Some(&owner) = self.wildcard_suffixes.get(ancestor) {
                        record_min_owner(&mut best, owner);
                    }
                }
            } else {
                if let Some(&owner) = self.exact_hosts.get(host.as_str()) {
                    record_min_owner(&mut best, owner);
                }
                for ancestor in dot_ancestors(host) {
                    if let Some(&owner) = self.wildcard_suffixes.get(ancestor) {
                        record_min_owner(&mut best, owner);
                    }
                }
            }
        }
        best
    }

    fn insert(&mut self, proxy: &Proxy, owner: ConflictOwner) {
        record_min_owner(&mut self.first_any, owner);
        if proxy.hosts.is_empty() {
            record_min_owner(&mut self.catch_all, owner);
            return;
        }
        for host in &proxy.hosts {
            if let Some(suffix) = host.strip_prefix("*.") {
                Self::insert_min(&mut self.wildcard_suffixes, suffix, owner);
                for ancestor in dot_ancestors(suffix) {
                    Self::insert_min(&mut self.wildcard_ancestors, ancestor, owner);
                }
            } else {
                Self::insert_min(&mut self.exact_hosts, host, owner);
                for ancestor in dot_ancestors(host) {
                    Self::insert_min(&mut self.exact_ancestors, ancestor, owner);
                }
            }
        }
    }
}

/// Incremental SNI host-conflict index under `sni_hosts_conflict` (exact vs
/// exact, or wildcard vs nested/equal wildcard; exact vs wildcard and empty
/// catch-alls do not conflict here).
#[derive(Default)]
struct SniHostIndex {
    exact_hosts: HashMap<String, ConflictOwner>,
    wildcard_suffixes: HashMap<String, ConflictOwner>,
    wildcard_ancestors: HashMap<String, ConflictOwner>,
}

impl SniHostIndex {
    fn conflict_owner(&self, hosts: &[String]) -> Option<ConflictOwner> {
        let mut best = None;
        for host in hosts {
            if let Some(suffix) = host.strip_prefix("*.") {
                if let Some(&owner) = self.wildcard_suffixes.get(suffix) {
                    record_min_owner(&mut best, owner);
                }
                if let Some(&owner) = self.wildcard_ancestors.get(suffix) {
                    record_min_owner(&mut best, owner);
                }
                for ancestor in dot_ancestors(suffix) {
                    if let Some(&owner) = self.wildcard_suffixes.get(ancestor) {
                        record_min_owner(&mut best, owner);
                    }
                }
            } else if let Some(&owner) = self.exact_hosts.get(host.as_str()) {
                record_min_owner(&mut best, owner);
            }
        }
        best
    }

    fn insert(&mut self, hosts: &[String], owner: ConflictOwner) {
        for host in hosts {
            if let Some(suffix) = host.strip_prefix("*.") {
                HostOnlyBucket::insert_min(&mut self.wildcard_suffixes, suffix, owner);
                for ancestor in dot_ancestors(suffix) {
                    HostOnlyBucket::insert_min(&mut self.wildcard_ancestors, ancestor, owner);
                }
            } else {
                HostOnlyBucket::insert_min(&mut self.exact_hosts, host, owner);
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct TcpsListenerTlsKey {
    verify_server_cert: bool,
    server_ca_cert_path: Option<String>,
    client_cert_path: Option<String>,
    client_key_path: Option<String>,
    san_allow_list: Vec<String>,
}

impl TcpsListenerTlsKey {
    fn from_proxy(proxy: &Proxy) -> Self {
        let tls = &proxy.resolved_tls;
        Self {
            verify_server_cert: tls.verify_server_cert,
            server_ca_cert_path: tls.server_ca_cert_path.clone(),
            client_cert_path: tls.client_cert_path.clone(),
            client_key_path: tls.client_key_path.clone(),
            san_allow_list: tls.san_allow_list.clone(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct StreamPortRepresentative {
    effective_scheme: BackendScheme,
    frontend_tls: bool,
    tcps_tls: Option<TcpsListenerTlsKey>,
}

impl StreamPortRepresentative {
    fn from_proxy(proxy: &Proxy) -> Self {
        let effective_scheme = proxy.effective_scheme();
        let tcps_tls = (effective_scheme == BackendScheme::Tcps && !proxy.passthrough)
            .then(|| TcpsListenerTlsKey::from_proxy(proxy));
        Self {
            effective_scheme,
            frontend_tls: proxy.frontend_tls,
            tcps_tls,
        }
    }

    fn matches(&self, proxy: &Proxy) -> bool {
        if proxy.effective_scheme() != self.effective_scheme
            || proxy.frontend_tls != self.frontend_tls
        {
            return false;
        }
        if let Some(expected_tls) = &self.tcps_tls {
            let tls = &proxy.resolved_tls;
            if tls.verify_server_cert != expected_tls.verify_server_cert
                || tls.server_ca_cert_path != expected_tls.server_ca_cert_path
                || tls.client_cert_path != expected_tls.client_cert_path
                || tls.client_key_path != expected_tls.client_key_path
                || tls.san_allow_list != expected_tls.san_allow_list
            {
                return false;
            }
        }
        true
    }
}

/// Incremental counters and SNI indexes for a subset of stream proxies on one
/// `listen_port`, matching the port-sharing rules of
/// [`GatewayConfig::validate_stream_proxies`].
#[derive(Default)]
struct StreamPortState {
    count: usize,
    representative: Option<StreamPortRepresentative>,
    passthrough_count: usize,
    opaque_sni_eligible_count: usize,
    terminating_sni_eligible_count: usize,
    stream_match_eligible_count: usize,
    node_waypoint_udp_count: usize,
    has_hosts_count: usize,
    has_stream_match_count: usize,
    pp_enabled_count: usize,
    empty_stream_match_count: usize,
    empty_hosts_count: usize,
    unmatched_sni_hosts: SniHostIndex,
    all_sni_hosts: SniHostIndex,
}

impl StreamPortState {
    fn proxy_has_stream_match(proxy: &Proxy) -> bool {
        proxy.stream_match.as_ref().is_some_and(|m| !m.is_empty())
    }

    fn insert(&mut self, proxy: &Proxy, owner: ConflictOwner) {
        if self.representative.is_none() {
            self.representative = Some(StreamPortRepresentative::from_proxy(proxy));
        }
        self.count += 1;
        if proxy.passthrough {
            self.passthrough_count += 1;
        }
        if !proxy.passthrough && proxy.joins_opaque_tls_sni_plane() {
            self.opaque_sni_eligible_count += 1;
        }
        if proxy.joins_terminating_tls_sni_plane() {
            self.terminating_sni_eligible_count += 1;
        }
        if !proxy.passthrough
            && matches!(
                proxy.dispatch_kind,
                DispatchKind::TcpRaw | DispatchKind::TcpTls
            )
        {
            self.stream_match_eligible_count += 1;
        }
        if proxy.joins_node_waypoint_udp_destination_plane() {
            self.node_waypoint_udp_count += 1;
        }
        if !proxy.hosts.is_empty() {
            self.has_hosts_count += 1;
        } else {
            self.empty_hosts_count += 1;
        }
        let has_match = Self::proxy_has_stream_match(proxy);
        if has_match {
            self.has_stream_match_count += 1;
        } else {
            self.empty_stream_match_count += 1;
            self.unmatched_sni_hosts.insert(&proxy.hosts, owner);
        }
        if proxy.stream_proxy_protocol == Some(true) {
            self.pp_enabled_count += 1;
        }
        self.all_sni_hosts.insert(&proxy.hosts, owner);
    }

    fn check_proxies(&self, candidate_proxies: &[&Proxy]) -> bool {
        let Some(first_candidate) = candidate_proxies.first().copied() else {
            return true;
        };
        let total = self.count + candidate_proxies.len();
        if total <= 1 {
            return true;
        }

        let mut passthrough_count = self.passthrough_count;
        let mut opaque_sni_eligible_count = self.opaque_sni_eligible_count;
        let mut terminating_sni_eligible_count = self.terminating_sni_eligible_count;
        let mut stream_match_eligible_count = self.stream_match_eligible_count;
        let mut node_waypoint_udp_count = self.node_waypoint_udp_count;
        let mut has_hosts_count = self.has_hosts_count;
        let mut has_stream_match_count = self.has_stream_match_count;
        let mut pp_enabled_count = self.pp_enabled_count;
        let mut empty_stream_match_count = self.empty_stream_match_count;
        let mut empty_hosts_count = self.empty_hosts_count;

        for &proxy in candidate_proxies {
            if proxy.passthrough {
                passthrough_count += 1;
            }
            if !proxy.passthrough && proxy.joins_opaque_tls_sni_plane() {
                opaque_sni_eligible_count += 1;
            }
            if proxy.joins_terminating_tls_sni_plane() {
                terminating_sni_eligible_count += 1;
            }
            if !proxy.passthrough
                && matches!(
                    proxy.dispatch_kind,
                    DispatchKind::TcpRaw | DispatchKind::TcpTls
                )
            {
                stream_match_eligible_count += 1;
            }
            if proxy.joins_node_waypoint_udp_destination_plane() {
                node_waypoint_udp_count += 1;
            }
            if !proxy.hosts.is_empty() {
                has_hosts_count += 1;
            } else {
                empty_hosts_count += 1;
            }
            if Self::proxy_has_stream_match(proxy) {
                has_stream_match_count += 1;
            } else {
                empty_stream_match_count += 1;
            }
            if proxy.stream_proxy_protocol == Some(true) {
                pp_enabled_count += 1;
            }
        }

        let node_waypoint_udp_group = node_waypoint_udp_count == total;
        if node_waypoint_udp_group {
            return true;
        }

        let all_passthrough = passthrough_count == total;
        let opaque_sni_group =
            !all_passthrough && opaque_sni_eligible_count == total && has_hosts_count > 0;
        let terminating_sni_group =
            !all_passthrough && terminating_sni_eligible_count == total && has_hosts_count > 0;
        let stream_match_group = stream_match_eligible_count == total && has_stream_match_count > 0;

        if !all_passthrough && !opaque_sni_group && !terminating_sni_group && !stream_match_group {
            return false;
        }

        if pp_enabled_count > 0 && pp_enabled_count != total {
            return false;
        }

        let owned_rep;
        let representative = match self.representative.as_ref() {
            Some(rep) => rep,
            None => {
                owned_rep = StreamPortRepresentative::from_proxy(first_candidate);
                &owned_rep
            }
        };
        if candidate_proxies
            .iter()
            .any(|proxy| !representative.matches(proxy))
        {
            return false;
        }

        if stream_match_group && !all_passthrough && !opaque_sni_group && !terminating_sni_group {
            return empty_stream_match_count <= 1;
        }

        if empty_hosts_count > 1 {
            return false;
        }

        let mut candidate_unmatched = (candidate_proxies.len() > 1).then(SniHostIndex::default);
        let mut candidate_all = (candidate_proxies.len() > 1).then(SniHostIndex::default);
        for &proxy in candidate_proxies {
            let has_match = Self::proxy_has_stream_match(proxy);
            let existing_conflict = if has_match {
                self.unmatched_sni_hosts.conflict_owner(&proxy.hosts)
            } else {
                self.all_sni_hosts.conflict_owner(&proxy.hosts)
            };
            if existing_conflict.is_some() {
                return false;
            }
            if let (Some(cand_unmatched), Some(cand_all)) =
                (candidate_unmatched.as_mut(), candidate_all.as_mut())
            {
                let self_conflict = if has_match {
                    cand_unmatched.conflict_owner(&proxy.hosts)
                } else {
                    cand_all.conflict_owner(&proxy.hosts)
                };
                if self_conflict.is_some() {
                    return false;
                }
                if !has_match {
                    cand_unmatched.insert(&proxy.hosts, ConflictOwner::Owner(0));
                }
                cand_all.insert(&proxy.hosts, ConflictOwner::Owner(0));
            }
        }
        true
    }
}

/// Everything [`StreamPortState::check_proxies`] reads from one admitted owner's
/// proxies on a port, except the SNI host names they declare.
///
/// Two owners with an equal shape get the same answer from every check that
/// does not compare host names, so one owner stands for all of them.
#[derive(PartialEq, Eq)]
struct StreamOwnerShape {
    all_passthrough: bool,
    all_opaque_sni_eligible: bool,
    all_terminating_sni_eligible: bool,
    all_stream_match_eligible: bool,
    all_node_waypoint_udp: bool,
    any_proxy_protocol: bool,
    all_proxy_protocol: bool,
    any_hosts: bool,
    any_stream_match: bool,
    /// Capped at 2: the checks only tell none, one, and several apart.
    empty_hosts: usize,
    /// Capped at 2, like `empty_hosts`.
    empty_stream_matches: usize,
    representative: StreamPortRepresentative,
}

impl StreamOwnerShape {
    /// `None` when `state` holds no proxy.
    fn from_state(state: &StreamPortState) -> Option<Self> {
        let representative = state.representative.clone()?;
        let all = |count: usize| count == state.count;
        Some(Self {
            all_passthrough: all(state.passthrough_count),
            all_opaque_sni_eligible: all(state.opaque_sni_eligible_count),
            all_terminating_sni_eligible: all(state.terminating_sni_eligible_count),
            all_stream_match_eligible: all(state.stream_match_eligible_count),
            all_node_waypoint_udp: all(state.node_waypoint_udp_count),
            any_proxy_protocol: state.pp_enabled_count > 0,
            all_proxy_protocol: all(state.pp_enabled_count),
            any_hosts: state.has_hosts_count > 0,
            any_stream_match: state.has_stream_match_count > 0,
            empty_hosts: state.empty_hosts_count.min(2),
            empty_stream_matches: state.empty_stream_match_count.min(2),
            representative,
        })
    }
}

/// The admitted owners of one stream port that share a [`StreamOwnerShape`].
struct StreamOwnerGroup {
    shape: StreamOwnerShape,
    /// The oldest owner in the group.
    first_owner: usize,
    unmatched_sni_hosts: SniHostIndex,
    all_sni_hosts: SniHostIndex,
}

impl StreamOwnerGroup {
    /// The oldest owner in the group whose SNI hosts conflict with a candidate
    /// proxy, under the same `stream_match` rule as
    /// [`StreamPortState::check_proxies`].
    fn first_sni_conflict_owner(&self, candidate_proxies: &[&Proxy]) -> Option<usize> {
        candidate_proxies
            .iter()
            .filter_map(|proxy| {
                if StreamPortState::proxy_has_stream_match(proxy) {
                    self.unmatched_sni_hosts.conflict_owner(&proxy.hosts)
                } else {
                    self.all_sni_hosts.conflict_owner(&proxy.hosts)
                }
            })
            .filter_map(|owner| match owner {
                ConflictOwner::Owner(owner_idx) => Some(owner_idx),
                ConflictOwner::Unowned => None,
            })
            .min()
    }
}

/// Incremental state for one stream `listen_port`, matching the port-sharing
/// rules of [`GatewayConfig::validate_stream_proxies`].
///
/// Admitted owners are grouped by [`StreamOwnerShape`], so naming the owner a
/// candidate conflicts with never rescans the port. The number of groups does
/// not grow with the number of owners: the admitted proxies on a port already
/// form one valid shared listener, so they agree on its kind, PROXY protocol
/// setting, and TLS settings, and can differ only in the remaining few
/// host and `stream_match` properties.
#[derive(Default)]
struct StreamPortBucket {
    all: StreamPortState,
    unowned: StreamPortState,
    /// Proxy indices of each admitted owner on this port.
    owner_proxies: HashMap<usize, Vec<usize>>,
    owner_groups: Vec<StreamOwnerGroup>,
}

impl StreamPortBucket {
    /// Admit every proxy `owner` has on this port. Owners are admitted oldest
    /// first, each at most once per port.
    fn admit(&mut self, indices: Vec<usize>, proxies: &[Proxy], owner: ConflictOwner) {
        for &idx in &indices {
            self.all.insert(&proxies[idx], owner);
        }
        let ConflictOwner::Owner(owner_idx) = owner else {
            for &idx in &indices {
                self.unowned.insert(&proxies[idx], owner);
            }
            return;
        };

        let mut owner_state = StreamPortState::default();
        for &idx in &indices {
            owner_state.insert(&proxies[idx], owner);
        }
        let Some(shape) = StreamOwnerShape::from_state(&owner_state) else {
            return;
        };
        let position = match self
            .owner_groups
            .iter()
            .position(|group| group.shape == shape)
        {
            Some(position) => position,
            None => {
                self.owner_groups.push(StreamOwnerGroup {
                    shape,
                    first_owner: owner_idx,
                    unmatched_sni_hosts: SniHostIndex::default(),
                    all_sni_hosts: SniHostIndex::default(),
                });
                self.owner_groups.len() - 1
            }
        };
        let group = &mut self.owner_groups[position];
        for &idx in &indices {
            let proxy = &proxies[idx];
            if !StreamPortState::proxy_has_stream_match(proxy) {
                group.unmatched_sni_hosts.insert(&proxy.hosts, owner);
            }
            group.all_sni_hosts.insert(&proxy.hosts, owner);
        }
        self.owner_proxies.insert(owner_idx, indices);
    }

    fn check_proxies(&self, candidate_proxies: &[&Proxy]) -> bool {
        self.all.check_proxies(candidate_proxies)
    }

    /// The oldest single owner on this port whose proxies conflict with
    /// `candidate_proxies` (the unowned proxies first), or `None` when the
    /// candidate conflicts only with several older owners taken together.
    ///
    /// Within one [`StreamOwnerGroup`] every owner gets the same answer except
    /// for SNI host conflicts. The oldest conflicting owner of a group is
    /// therefore its oldest owner or its oldest owner with an SNI conflict,
    /// and checking those two per group is exact.
    fn find_conflict_owner(
        &self,
        candidate_proxies: &[&Proxy],
        proxies: &[Proxy],
    ) -> Option<ConflictOwner> {
        if !self.unowned.check_proxies(candidate_proxies) {
            return Some(ConflictOwner::Unowned);
        }

        let mut earliest: Option<usize> = None;
        let mut combined: Vec<&Proxy> = Vec::new();
        for group in &self.owner_groups {
            let sni_owner = group.first_sni_conflict_owner(candidate_proxies);
            for owner_idx in std::iter::once(group.first_owner).chain(sni_owner) {
                if earliest.is_some_and(|current| current <= owner_idx) {
                    continue;
                }
                let Some(indices) = self.owner_proxies.get(&owner_idx) else {
                    continue;
                };
                record_stream_port_conflict_owner_check();
                // The unowned and this owner's proxies are both admitted, so
                // checking the owner's and the candidate's proxies on top of
                // the unowned ones judges exactly those three sets together.
                combined.clear();
                combined.extend(indices.iter().map(|&idx| &proxies[idx]));
                combined.extend_from_slice(candidate_proxies);
                if !self.unowned.check_proxies(&combined) {
                    earliest = Some(owner_idx);
                }
            }
        }
        earliest.map(ConflictOwner::Owner)
    }
}

enum NamespaceRejection {
    /// The candidate's own proxies fail without any other route.
    OwnFailure,
    /// The oldest single owner the candidate conflicts with.
    Conflict(ConflictOwner),
    /// The candidate conflicts on this stream port only with several older
    /// owners taken together. Every other check compares proxies in pairs.
    CombinedStreamConflict(u16),
}

/// Incremental cross-proxy admission index for one failing namespace.
struct NamespaceAdmissionIndex {
    gamma: GammaExemptionTable,
    seen_proxy_ids: HashMap<String, ConflictOwner>,
    by_path: HashMap<Option<u16>, HashMap<String, PathBucket>>,
    host_only: HashMap<Option<u16>, HostOnlyBucket>,
    stream_ports: HashMap<u16, StreamPortBucket>,
}

impl NamespaceAdmissionIndex {
    fn new(mesh: Option<&MeshConfig>, cluster_domain: &str) -> Self {
        Self {
            gamma: GammaExemptionTable::from_mesh(mesh, cluster_domain),
            seen_proxy_ids: HashMap::new(),
            by_path: HashMap::new(),
            host_only: HashMap::new(),
            stream_ports: HashMap::new(),
        }
    }

    fn check_batch(
        &self,
        candidate_indices: &[usize],
        proxies: &[Proxy],
        single_errors: &[Option<(u8, String)>],
    ) -> Result<(), NamespaceRejection> {
        // Phase 1: per-proxy validity (precomputed once per proxy) and
        // self-conflicts among the candidate's own proxies in this namespace.
        if candidate_indices
            .iter()
            .any(|&idx| single_errors[idx].is_some())
        {
            return Err(NamespaceRejection::OwnFailure);
        }

        let mut candidate_stream_ports: BTreeMap<u16, Vec<&Proxy>> = BTreeMap::new();
        for &idx in candidate_indices {
            let proxy = &proxies[idx];
            if proxy.dispatch_kind.is_stream()
                && let Some(port) = proxy.listen_port
                && port >= 1
            {
                candidate_stream_ports.entry(port).or_default().push(proxy);
            }
        }

        if candidate_indices.len() >= 2 {
            let mut own_ids: HashSet<&str> = HashSet::with_capacity(candidate_indices.len());
            let mut own_by_path: HashMap<(Option<u16>, &str), PathBucket> = HashMap::new();
            let mut own_host_only: HashMap<Option<u16>, HostOnlyBucket> = HashMap::new();
            for &idx in candidate_indices {
                let proxy = &proxies[idx];
                if !own_ids.insert(proxy.id.as_str()) {
                    return Err(NamespaceRejection::OwnFailure);
                }
                if proxy.dispatch_kind.is_stream() || is_service_waypoint_l7_route_id(&proxy.id) {
                    continue;
                }
                match proxy.listen_path.as_deref() {
                    Some(path) => {
                        let bucket = own_by_path.entry((proxy.listen_port, path)).or_default();
                        if bucket
                            .conflict_owner(
                                proxy,
                                proxies,
                                proxy.listen_port.is_none() && path == "/",
                                &self.gamma,
                            )
                            .is_some()
                        {
                            return Err(NamespaceRejection::OwnFailure);
                        }
                        bucket.insert(idx, proxy, ConflictOwner::Owner(0));
                    }
                    None => {
                        let bucket = own_host_only.entry(proxy.listen_port).or_default();
                        if bucket.conflict_owner(proxy).is_some() {
                            return Err(NamespaceRejection::OwnFailure);
                        }
                        bucket.insert(proxy, ConflictOwner::Owner(0));
                    }
                }
            }
            for port_proxies in candidate_stream_ports.values() {
                if port_proxies.len() >= 2
                    && !StreamPortState::default().check_proxies(port_proxies)
                {
                    return Err(NamespaceRejection::OwnFailure);
                }
            }
        }

        // Phase 2: conflicts between candidate and already-admitted proxies.
        let mut earliest_owner: Option<ConflictOwner> = None;
        let mut combined_conflict_port: Option<u16> = None;

        for &idx in candidate_indices {
            let proxy = &proxies[idx];
            if let Some(&owner) = self.seen_proxy_ids.get(proxy.id.as_str()) {
                record_min_owner(&mut earliest_owner, owner);
            }
            if proxy.dispatch_kind.is_stream() || is_service_waypoint_l7_route_id(&proxy.id) {
                continue;
            }
            match proxy.listen_path.as_deref() {
                Some(path) => {
                    if let Some(bucket) = self
                        .by_path
                        .get(&proxy.listen_port)
                        .and_then(|by_listen_path| by_listen_path.get(path))
                        && let Some(owner) = bucket.conflict_owner(
                            proxy,
                            proxies,
                            proxy.listen_port.is_none() && path == "/",
                            &self.gamma,
                        )
                    {
                        record_min_owner(&mut earliest_owner, owner);
                    }
                }
                None => {
                    if let Some(bucket) = self.host_only.get(&proxy.listen_port)
                        && let Some(owner) = bucket.conflict_owner(proxy)
                    {
                        record_min_owner(&mut earliest_owner, owner);
                    }
                }
            }
        }

        for (port, port_proxies) in &candidate_stream_ports {
            if let Some(bucket) = self.stream_ports.get(port)
                && !bucket.check_proxies(port_proxies)
            {
                match bucket.find_conflict_owner(port_proxies, proxies) {
                    Some(owner) => record_min_owner(&mut earliest_owner, owner),
                    None => {
                        combined_conflict_port.get_or_insert(*port);
                    }
                }
            }
        }

        match (earliest_owner, combined_conflict_port) {
            (Some(owner), _) => Err(NamespaceRejection::Conflict(owner)),
            (None, Some(port)) => Err(NamespaceRejection::CombinedStreamConflict(port)),
            (None, None) => Ok(()),
        }
    }

    fn admit_batch(&mut self, indices: &[usize], proxies: &[Proxy], owner: ConflictOwner) {
        let mut stream_ports: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
        for &idx in indices {
            let proxy = &proxies[idx];
            self.seen_proxy_ids
                .entry(proxy.id.clone())
                .and_modify(|existing| {
                    if owner < *existing {
                        *existing = owner;
                    }
                })
                .or_insert(owner);
            if proxy.dispatch_kind.is_stream() {
                if let Some(port) = proxy.listen_port
                    && port >= 1
                {
                    stream_ports.entry(port).or_default().push(idx);
                }
                continue;
            }
            if is_service_waypoint_l7_route_id(&proxy.id) {
                continue;
            }
            match proxy.listen_path.as_deref() {
                Some(path) => {
                    self.by_path
                        .entry(proxy.listen_port)
                        .or_default()
                        .entry(path.to_string())
                        .or_default()
                        .insert(idx, proxy, owner);
                }
                None => {
                    self.host_only
                        .entry(proxy.listen_port)
                        .or_default()
                        .insert(proxy, owner);
                }
            }
        }
        for (port, port_indices) in stream_ports {
            self.stream_ports
                .entry(port)
                .or_default()
                .admit(port_indices, proxies, owner);
        }
    }
}

/// Normalized proxies, precomputed single-proxy errors, and incremental
/// admission state for one failing namespace.
struct FailingNamespace {
    mesh: Option<Box<MeshConfig>>,
    proxies: Vec<Proxy>,
    single_errors: Vec<Option<(u8, String)>>,
    admitted_mask: Vec<bool>,
    index: NamespaceAdmissionIndex,
}

/// Why route-table admission left a failing namespace to the publication gate.
enum UnresolvableReason {
    /// Proxies no route object owns fail the data plane's checks, so refusing
    /// route objects cannot repair the namespace.
    UnownedRoutes,
    /// The full validators reject the admitted table: the incremental index
    /// accepted something they refuse. Carries their first error.
    AdmittedTableRejected(String),
}

fn unresolvable_namespace_warning(namespace: &str, reason: &UnresolvableReason) -> String {
    match reason {
        UnresolvableReason::UnownedRoutes => format!(
            "translated routes in namespace {namespace:?} that no route object owns fail the \
             data plane's checks; the controller keeps that namespace on its last accepted \
             Kubernetes configuration until they are fixed"
        ),
        UnresolvableReason::AdmittedTableRejected(first_error) => format!(
            "the routes admitted in namespace {namespace:?} still fail the data plane's checks \
             ({first_error}); the controller keeps that namespace on its last accepted \
             Kubernetes configuration until they pass. Route admission should have refused one \
             of those routes, so this is a controller defect worth reporting"
        ),
    }
}

/// The two warnings for a namespace left to the publication gate: unowned
/// routes first, then an admitted table the full validators reject with
/// `first_error`. The second one has no known trigger, so tests read its text
/// here.
#[cfg(feature = "test-support")]
pub fn route_table_admission_unresolvable_warnings_for_test(
    namespace: &str,
    first_error: &str,
) -> (String, String) {
    (
        unresolvable_namespace_warning(namespace, &UnresolvableReason::UnownedRoutes),
        unresolvable_namespace_warning(
            namespace,
            &UnresolvableReason::AdmittedTableRejected(first_error.to_string()),
        ),
    )
}

struct AdmissionOutcome {
    refusals: Vec<ObjectRefusal>,
    unresolvable_namespaces: Vec<(String, UnresolvableReason)>,
}

/// The route-owning objects whose proxies would make a data plane refuse a
/// namespace's snapshot, as refusals in conflict order. See the module
/// documentation.
///
/// Empty when every namespace passes (the normal case: one validator run per
/// namespace and no further work), or when the only failures come from
/// proxies no route object owns, which no refusal here could repair; those
/// are left for the publication gate (`publish_k8s_reconcile`), which keeps
/// the namespace on its last accepted Kubernetes resources.
///
/// Owners are admitted in ONE global conflict order across every failing
/// namespace, not namespace by namespace. A public VirtualService projects its
/// L4 routes into several namespaces; judging namespaces one at a time could
/// refuse a newer route in one namespace because of a VirtualService that a
/// later pass then refuses in another.
pub(super) fn refuse_data_plane_rejected_route_owners(
    acc: &mut K8sAccumulator,
    objects: &[&K8sObject],
) -> Vec<ObjectRefusal> {
    let invalid_ids = invalid_upstream_and_plugin_id_owners(acc, objects);
    if !invalid_ids.is_empty() {
        return invalid_ids
            .into_iter()
            .map(|(object, message)| ObjectRefusal::new(object, invalid_resource(object, message)))
            .collect();
    }

    let cluster_domain = acc.options.cluster_domain.clone();
    let proxies_with_owners: Vec<(&Proxy, Option<K8sResourceKey>)> = acc
        .config
        .proxies
        .iter()
        .map(|proxy| {
            let owner = namespaced_resource_key(&proxy.namespace, &proxy.id).and_then(|key| {
                acc.istio_virtual_service_proxy_owners
                    .get(&key)
                    .or_else(|| acc.gateway_api_route_proxy_owners.get(&key))
                    .cloned()
            });
            (proxy, owner)
        })
        .collect();

    let outcome = run_incremental_admission(
        &proxies_with_owners,
        &acc.gateway_api_dispatch_proxy_contributions,
        &acc.mesh.virtual_service_http_routes,
        objects,
        &cluster_domain,
    );

    for (namespace, reason) in outcome.unresolvable_namespaces {
        acc.push_warning_once(unresolvable_namespace_warning(&namespace, &reason));
    }
    outcome.refusals
}

/// The objects that own an upstream or plugin config whose id no data plane
/// accepts, with the reason. The namespace views of the route-table checks hold
/// proxies only, so these ids are judged on their own. A route's plugin configs
/// belong to the object that owns their proxy.
fn invalid_upstream_and_plugin_id_owners<'a>(
    acc: &K8sAccumulator,
    objects: &[&'a K8sObject],
) -> Vec<(&'a K8sObject, String)> {
    let mut invalid: HashMap<&K8sResourceKey, String> = HashMap::new();
    for upstream in &acc.config.upstreams {
        let Err(error) = validate_resource_id(&upstream.id) else {
            continue;
        };
        let key = namespaced_resource_key(&upstream.namespace, &upstream.id);
        if let Some(owner) = key.and_then(|key| {
            acc.istio_virtual_service_upstream_owners
                .get(&key)
                .or_else(|| acc.gateway_api_route_upstream_owners.get(&key))
        }) {
            invalid.entry(owner).or_insert_with(|| {
                format!("an upstream generated from this route has an invalid id: {error}")
            });
        }
    }
    for plugin in &acc.config.plugin_configs {
        let Err(error) = validate_resource_id(&plugin.id) else {
            continue;
        };
        let key = plugin
            .proxy_id
            .as_deref()
            .and_then(|proxy_id| namespaced_resource_key(&plugin.namespace, proxy_id));
        if let Some(owner) = key.and_then(|key| {
            acc.istio_virtual_service_proxy_owners
                .get(&key)
                .or_else(|| acc.gateway_api_route_proxy_owners.get(&key))
        }) {
            invalid.entry(owner).or_insert_with(|| {
                format!("a plugin config generated from this route has an invalid id: {error}")
            });
        }
    }
    if invalid.is_empty() {
        return Vec::new();
    }
    objects
        .iter()
        .filter_map(|object| {
            let message = invalid.remove(&K8sResourceKey::from_object(object))?;
            Some((*object, message))
        })
        .collect()
}

fn run_incremental_admission(
    proxies_with_owners: &[(&Proxy, Option<K8sResourceKey>)],
    merged_routes: &MergedRoutes,
    mesh_routes: &[MeshVirtualServiceHttpRoutes],
    objects: &[&K8sObject],
    cluster_domain: &str,
) -> AdmissionOutcome {
    let mut by_namespace: BTreeMap<&str, Vec<(&Proxy, Option<&K8sResourceKey>)>> = BTreeMap::new();
    for (proxy, owner) in proxies_with_owners {
        by_namespace
            .entry(proxy.namespace.as_str())
            .or_default()
            .push((*proxy, owner.as_ref()));
    }

    let mut failing: BTreeMap<&str, FailingNamespace> = BTreeMap::new();
    let mut owners: BTreeMap<K8sResourceKey, OwnedRoutes<'_>> = BTreeMap::new();
    let mut unresolvable_namespaces: Vec<(String, UnresolvableReason)> = Vec::new();
    let mut objects_by_key: Option<HashMap<K8sResourceKey, &K8sObject>> = None;

    for (namespace, entries) in by_namespace {
        let mesh = namespace_mesh_routes(mesh_routes, namespace);
        let raw_proxies: Vec<&Proxy> = entries.iter().map(|(proxy, _)| *proxy).collect();
        let view = build_normalized_namespace_view(&raw_proxies, mesh);

        // Compute per-proxy, node-independent field validity ONCE per proxy,
        // then run the cross-proxy namespace validators once on the full view.
        let single_errors: Vec<Option<(u8, String)>> = view
            .proxies
            .iter()
            .map(Proxy::first_data_plane_field_error)
            .collect();
        record_single_proxy_field_validations(view.proxies.len());
        let any_single_error = single_errors.iter().any(Option::is_some);
        let namespace_ok = !any_single_error
            && view.validate_unique_resource_ids().is_ok()
            && view
                .validate_unique_listen_paths_with_cluster_domain(cluster_domain)
                .is_ok()
            && view.validate_stream_proxies().is_ok();
        record_full_namespace_validation();
        if namespace_ok {
            continue;
        }

        let objects_by_key = objects_by_key.get_or_insert_with(|| {
            objects
                .iter()
                .map(|object| (K8sResourceKey::from_object(object), *object))
                .collect()
        });

        let mut unowned_indices: Vec<usize> = Vec::new();
        // `(object, proxy, error of the claim that merged into the proxy)`.
        let mut owned_entries: Vec<(&K8sObject, usize, Option<&str>)> = Vec::new();
        for (proxy_idx, (proxy, owner_key)) in entries.iter().enumerate() {
            let owner = owner_key.and_then(|key| Some((key, *objects_by_key.get(key)?)));
            let Some((owner_key, object)) = owner else {
                unowned_indices.push(proxy_idx);
                continue;
            };
            owned_entries.push((object, proxy_idx, None));
            if single_errors[proxy_idx].is_none() {
                continue;
            }
            let merged = namespaced_resource_key(&proxy.namespace, &proxy.id)
                .and_then(|key| merged_routes.get(&key));
            for (route, contribution) in merged.into_iter().flatten() {
                if route != owner_key
                    && let Some(claim_error) = contribution.field_error.as_deref()
                    && let Some(&object) = objects_by_key.get(route)
                {
                    owned_entries.push((object, proxy_idx, Some(claim_error)));
                }
            }
        }

        let mut index = NamespaceAdmissionIndex::new(view.mesh.as_deref(), cluster_domain);
        if owned_entries.is_empty()
            || index
                .check_batch(&unowned_indices, &view.proxies, &single_errors)
                .is_err()
        {
            unresolvable_namespaces
                .push((namespace.to_string(), UnresolvableReason::UnownedRoutes));
            continue;
        }

        let mut admitted_mask = vec![false; view.proxies.len()];
        for &idx in &unowned_indices {
            admitted_mask[idx] = true;
        }
        index.admit_batch(&unowned_indices, &view.proxies, ConflictOwner::Unowned);

        for (object, proxy_idx, merged_claim_error) in owned_entries {
            let owned = owners
                .entry(K8sResourceKey::from_object(object))
                .or_insert_with(|| OwnedRoutes {
                    object,
                    created: object
                        .metadata
                        .creation_timestamp
                        .as_deref()
                        .and_then(parse_k8s_timestamp),
                    proxies: BTreeMap::new(),
                    merged_claim_error: None,
                });
            owned.proxies.entry(namespace).or_default().push(proxy_idx);
            owned.merged_claim_error = owned.merged_claim_error.or(merged_claim_error);
        }

        failing.insert(
            namespace,
            FailingNamespace {
                mesh: view.mesh,
                proxies: view.proxies,
                single_errors,
                admitted_mask,
                index,
            },
        );
    }

    let mut owners: Vec<OwnedRoutes<'_>> = owners.into_values().collect();
    owners.sort_by(OwnedRoutes::conflict_order);

    // Admit owners one at a time in conflict order using the incremental index.
    // Every check is read-only until all of the candidate's namespaces pass, so
    // a cross-namespace candidate that loses in one namespace leaves no state
    // behind in any other.
    let mut refusals: Vec<ObjectRefusal> = Vec::new();
    for (owner_idx, candidate) in owners.iter().enumerate() {
        let failed = candidate
            .proxies
            .iter()
            .find_map(|(namespace, proxy_indices)| {
                let state = failing.get(namespace)?;
                state
                    .index
                    .check_batch(proxy_indices, &state.proxies, &state.single_errors)
                    .err()
                    .map(|rejection| (*namespace, proxy_indices.as_slice(), state, rejection))
            });
        let Some((namespace, proxy_indices, state, rejection)) = failed else {
            for (namespace, proxy_indices) in &candidate.proxies {
                if let Some(state) = failing.get_mut(namespace) {
                    for &idx in proxy_indices {
                        state.admitted_mask[idx] = true;
                    }
                    state.index.admit_batch(
                        proxy_indices,
                        &state.proxies,
                        ConflictOwner::Owner(owner_idx),
                    );
                }
            }
            continue;
        };

        let reason = match rejection {
            NamespaceRejection::OwnFailure => match candidate.merged_claim_error {
                Some(error) => format!("its routes fail the data plane's checks ({error})"),
                None => own_failure_reason(
                    proxy_indices,
                    &state.proxies,
                    &state.single_errors,
                    &state.mesh,
                    cluster_domain,
                ),
            },
            NamespaceRejection::Conflict(ConflictOwner::Unowned) => {
                "its routes conflict with routes the controller generates for that namespace"
                    .to_string()
            }
            NamespaceRejection::Conflict(ConflictOwner::Owner(older_idx)) => {
                let older = &owners[older_idx];
                owner_conflict_reason(
                    candidate.reaches_another_namespace(),
                    older.reaches_another_namespace(),
                    &older.describe(),
                )
            }
            NamespaceRejection::CombinedStreamConflict(port) => {
                combined_stream_conflict_reason(port, candidate.reaches_another_namespace())
            }
        };
        let error = invalid_resource(
            candidate.object,
            format!(
                "{} routes are refused in namespace {:?}: {reason}. A data plane refuses the \
                 whole snapshot of a namespace that fails its checks, so the resource that \
                 ranks first keeps its routes",
                candidate.object.kind, namespace
            ),
        );
        refusals.push(ObjectRefusal::new(candidate.object, error));
    }

    // Verify each failing namespace's final admitted table once with the full
    // data-plane validators, moving the already-normalized proxies without
    // cloning. This guarantees the incremental index can never silently admit a
    // table the full validators reject.
    for (namespace, state) in failing {
        let admitted_proxies: Vec<Proxy> = state
            .proxies
            .into_iter()
            .enumerate()
            .filter_map(|(idx, proxy)| state.admitted_mask[idx].then_some(proxy))
            .collect();
        let final_view = GatewayConfig {
            proxies: admitted_proxies,
            mesh: state.mesh,
            ..GatewayConfig::default()
        };
        let final_errors = validate_normalized_namespace_view(&final_view, cluster_domain);
        debug_assert!(
            final_errors.is_empty(),
            "incremental route-table admission left validator errors in namespace {namespace:?}: \
             {final_errors:?}"
        );
        if let Some(first_error) = final_errors.first() {
            unresolvable_namespaces.push((
                namespace.to_string(),
                UnresolvableReason::AdmittedTableRejected(first_error.clone()),
            ));
        }
    }

    AdmissionOutcome {
        refusals,
        unresolvable_namespaces,
    }
}

/// The refusal reason when no single admitted resource conflicts with the
/// candidate, but several of them do together on one stream port. They are
/// older, unless the candidate ranks last because it serves in another
/// namespace.
fn combined_stream_conflict_reason(port: u16, candidate_reaches_another_namespace: bool) -> String {
    let resources = if candidate_reaches_another_namespace {
        "resources that rank before it"
    } else {
        "older resources"
    };
    format!(
        "its routes conflict on port {port} with the combined stream routes of several \
         {resources}; no single one of them conflicts with it alone"
    )
}

/// Format the refusal reason when `candidate`'s own proxies in `namespace` fail
/// on their own, matching the first error `namespace_view_errors(own)` returns.
fn own_failure_reason(
    proxy_indices: &[usize],
    proxies: &[Proxy],
    single_errors: &[Option<(u8, String)>],
    mesh: &Option<Box<MeshConfig>>,
    cluster_domain: &str,
) -> String {
    if proxy_indices.len() == 1
        && let Some((_, first)) = &single_errors[proxy_indices[0]]
    {
        return format!("its routes fail the data plane's checks ({first})");
    }
    // Stages 0 (`validate_all_fields_without_node_local_checks`) and 1
    // (`validate_hosts`) run before every cross-proxy check, so when any proxy
    // of the candidate failed at stage 0 or 1 the earliest one is guaranteed to
    // be the exact first error without re-validating.
    let earliest_early_stage = proxy_indices
        .iter()
        .filter_map(|&idx| single_errors[idx].as_ref())
        .filter(|(stage, _)| *stage <= 1)
        .min_by_key(|(stage, _)| *stage);
    if let Some((_, first)) = earliest_early_stage {
        return format!("its routes fail the data plane's checks ({first})");
    }
    let own_proxies: Vec<Proxy> = proxy_indices
        .iter()
        .map(|&idx| proxies[idx].clone())
        .collect();
    record_proxy_clones(own_proxies.len());
    let own_view = GatewayConfig {
        proxies: own_proxies,
        mesh: mesh.clone(),
        ..GatewayConfig::default()
    };
    if let Some(first) = validate_normalized_namespace_view(&own_view, cluster_domain)
        .into_iter()
        .next()
    {
        return format!("its routes fail the data plane's checks ({first})");
    }
    "its routes fail the data plane's checks".to_string()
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

fn build_normalized_namespace_view(
    proxies: &[&Proxy],
    mesh: Option<Box<MeshConfig>>,
) -> GatewayConfig {
    record_proxy_clones(proxies.len());
    let mut view = GatewayConfig {
        proxies: proxies.iter().map(|proxy| (*proxy).clone()).collect(),
        mesh,
        ..GatewayConfig::default()
    };
    view.normalize_fields();
    view.resolve_upstream_tls();
    view
}

/// The errors a data plane would refuse this already-normalized namespace view
/// for, judged by the data plane's own snapshot checks in its order
/// (`grpc::dp_client`): node-independent field validation, hosts, unique
/// resource IDs, regex and encoded listen paths, resource ID syntax,
/// listen-path uniqueness, and stream ports.
fn validate_normalized_namespace_view(view: &GatewayConfig, cluster_domain: &str) -> Vec<String> {
    record_full_namespace_validation();
    record_single_proxy_field_validations(view.proxies.len());
    let mut errors = Vec::new();
    if let Err(found) = view.validate_all_fields_without_node_local_checks() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_hosts() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_unique_resource_ids() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_regex_listen_paths() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_listen_path_encodings() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_resource_ids() {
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

/// Equivalence-test output comparing incremental admission against the full
/// greedy reference implementation on the exact same inputs.
#[cfg(feature = "test-support")]
#[derive(Debug, PartialEq, Eq)]
pub struct RouteTableAdmissionEquivalenceReport {
    pub incremental_refusals: Vec<(String, String)>,
    pub naive_refusals: Vec<(String, String)>,
    pub incremental_unresolvable: Vec<String>,
    pub naive_unresolvable: Vec<String>,
}

/// Run both the incremental route-table admission pass and the full greedy
/// reference oracle on the exact same `(proxy, owner)` table and return both
/// refused sets and reasons for equivalence testing.
#[cfg(feature = "test-support")]
pub fn compare_route_table_admission_against_naive_for_test(
    proxies_with_owners: &[(Proxy, Option<K8sResourceKey>)],
    mesh_routes: &[MeshVirtualServiceHttpRoutes],
    objects: &[K8sObject],
    cluster_domain: &str,
) -> RouteTableAdmissionEquivalenceReport {
    let refs: Vec<(&Proxy, Option<K8sResourceKey>)> = proxies_with_owners
        .iter()
        .map(|(proxy, owner)| (proxy, owner.clone()))
        .collect();
    let object_refs: Vec<&K8sObject> = objects.iter().collect();

    let incremental = run_incremental_admission(
        &refs,
        &MergedRoutes::new(),
        mesh_routes,
        &object_refs,
        cluster_domain,
    );
    let naive = run_naive_reference_admission(&refs, mesh_routes, &object_refs, cluster_domain);

    use super::K8sTranslateError;

    let format_refusals = |refusals: Vec<ObjectRefusal>| -> Vec<(String, String)> {
        refusals
            .into_iter()
            .map(|refusal| match refusal.error {
                K8sTranslateError::InvalidResource {
                    kind,
                    namespace,
                    name,
                    message,
                } => (format!("{kind}/{namespace}/{name}"), message),
                K8sTranslateError::Unsupported(res) => (
                    format!("{}/{}/{}", res.kind, res.namespace, res.name),
                    res.reason,
                ),
            })
            .collect()
    };

    RouteTableAdmissionEquivalenceReport {
        incremental_refusals: format_refusals(incremental.refusals),
        naive_refusals: format_refusals(naive.refusals),
        incremental_unresolvable: incremental
            .unresolvable_namespaces
            .into_iter()
            .map(|(namespace, _)| namespace)
            .collect(),
        naive_unresolvable: naive
            .unresolvable_namespaces
            .into_iter()
            .map(|(namespace, _)| namespace)
            .collect(),
    }
}

#[cfg(feature = "test-support")]
fn run_naive_reference_admission(
    proxies_with_owners: &[(&Proxy, Option<K8sResourceKey>)],
    mesh_routes: &[MeshVirtualServiceHttpRoutes],
    objects: &[&K8sObject],
    cluster_domain: &str,
) -> AdmissionOutcome {
    struct NaiveOwnedRoutes<'a> {
        object: &'a K8sObject,
        created: Option<UtcTimestamp>,
        proxies: BTreeMap<&'a str, Vec<&'a Proxy>>,
    }
    impl NaiveOwnedRoutes<'_> {
        fn reaches_another_namespace(&self) -> bool {
            virtual_service_reaches_another_namespace(self.object, self.proxies.keys().copied())
        }

        fn conflict_order(&self, other: &Self) -> Ordering {
            self.reaches_another_namespace()
                .cmp(&other.reaches_another_namespace())
                .then_with(|| compare_creation_timestamps(&self.created, &other.created))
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
    struct NaiveFailingNamespace<'a> {
        mesh: Option<Box<MeshConfig>>,
        unowned: Vec<&'a Proxy>,
    }

    let view_errors = |proxies: &[&Proxy], mesh: &Option<Box<MeshConfig>>| -> Vec<String> {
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
        if let Err(found) = view.validate_unique_resource_ids() {
            errors.extend(found);
        }
        if let Err(found) = view.validate_regex_listen_paths() {
            errors.extend(found);
        }
        if let Err(found) = view.validate_listen_path_encodings() {
            errors.extend(found);
        }
        if let Err(found) = view.validate_resource_ids() {
            errors.extend(found);
        }
        if let Err(found) = view.validate_unique_listen_paths_with_cluster_domain(cluster_domain) {
            errors.extend(found);
        }
        if let Err(found) = view.validate_stream_proxies() {
            errors.extend(found);
        }
        errors
    };

    let mut by_namespace: BTreeMap<&str, Vec<(&Proxy, Option<&K8sResourceKey>)>> = BTreeMap::new();
    for (proxy, owner) in proxies_with_owners {
        by_namespace
            .entry(proxy.namespace.as_str())
            .or_default()
            .push((*proxy, owner.as_ref()));
    }

    let mut failing: BTreeMap<&str, NaiveFailingNamespace<'_>> = BTreeMap::new();
    let mut owners: BTreeMap<K8sResourceKey, NaiveOwnedRoutes<'_>> = BTreeMap::new();
    let mut unresolvable_namespaces: Vec<(String, UnresolvableReason)> = Vec::new();
    let objects_by_key: HashMap<K8sResourceKey, &K8sObject> = objects
        .iter()
        .map(|object| (K8sResourceKey::from_object(object), *object))
        .collect();

    for (namespace, entries) in by_namespace {
        let mesh = namespace_mesh_routes(mesh_routes, namespace);
        let raw_proxies: Vec<&Proxy> = entries.iter().map(|(proxy, _)| *proxy).collect();
        if view_errors(&raw_proxies, &mesh).is_empty() {
            continue;
        }
        let mut unowned: Vec<&Proxy> = Vec::new();
        let mut owned: Vec<(&K8sObject, &Proxy)> = Vec::new();
        for (proxy, owner_key) in entries {
            match owner_key.and_then(|key| objects_by_key.get(key).copied()) {
                Some(object) => owned.push((object, proxy)),
                None => unowned.push(proxy),
            }
        }
        if !view_errors(&unowned, &mesh).is_empty() {
            unresolvable_namespaces
                .push((namespace.to_string(), UnresolvableReason::UnownedRoutes));
            continue;
        }
        for (object, proxy) in owned {
            owners
                .entry(K8sResourceKey::from_object(object))
                .or_insert_with(|| NaiveOwnedRoutes {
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
        failing.insert(namespace, NaiveFailingNamespace { mesh, unowned });
    }

    let mut owners: Vec<NaiveOwnedRoutes<'_>> = owners.into_values().collect();
    owners.sort_by(NaiveOwnedRoutes::conflict_order);

    let mut admitted: BTreeMap<&str, Vec<&Proxy>> = failing
        .iter()
        .map(|(namespace, view)| (*namespace, view.unowned.clone()))
        .collect();
    let mut admitted_owners: Vec<&NaiveOwnedRoutes<'_>> = Vec::new();
    let mut refusals: Vec<ObjectRefusal> = Vec::new();
    for candidate in &owners {
        let failed = candidate.proxies.iter().find_map(|(namespace, proxies)| {
            let view = failing.get(namespace)?;
            let mut table = admitted.get(namespace).cloned().unwrap_or_default();
            table.extend(proxies.iter().copied());
            (!view_errors(&table, &view.mesh).is_empty()).then_some((*namespace, view))
        });
        let Some((namespace, view)) = failed else {
            for (namespace, proxies) in &candidate.proxies {
                admitted
                    .entry(*namespace)
                    .or_default()
                    .extend(proxies.iter().copied());
            }
            admitted_owners.push(candidate);
            continue;
        };
        let own = candidate
            .proxies
            .get(namespace)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let reason = if let Some(first) = view_errors(own, &view.mesh).into_iter().next() {
            format!("its routes fail the data plane's checks ({first})")
        } else {
            let mut with_unowned = view.unowned.clone();
            with_unowned.extend(own.iter().copied());
            if !view_errors(&with_unowned, &view.mesh).is_empty() {
                "its routes conflict with routes the controller generates for that namespace"
                    .to_string()
            } else {
                admitted_owners
                    .iter()
                    .filter(|older| older.proxies.contains_key(namespace))
                    .find_map(|older| {
                        let mut pair = with_unowned.clone();
                        if let Some(older_proxies) = older.proxies.get(namespace) {
                            pair.extend(older_proxies.iter().copied());
                        }
                        (!view_errors(&pair, &view.mesh).is_empty()).then(|| {
                            owner_conflict_reason(
                                candidate.reaches_another_namespace(),
                                older.reaches_another_namespace(),
                                &older.describe(),
                            )
                        })
                    })
                    .unwrap_or_else(|| {
                        let ports: BTreeSet<u16> =
                            own.iter().filter_map(|proxy| proxy.listen_port).collect();
                        let older = admitted.get(namespace).map(Vec::as_slice);
                        ports
                            .into_iter()
                            .find(|port| {
                                let on_port: Vec<&Proxy> = older
                                    .unwrap_or_default()
                                    .iter()
                                    .chain(own)
                                    .copied()
                                    .filter(|proxy| proxy.listen_port == Some(*port))
                                    .collect();
                                !view_errors(&on_port, &view.mesh).is_empty()
                            })
                            .map(|port| {
                                combined_stream_conflict_reason(
                                    port,
                                    candidate.reaches_another_namespace(),
                                )
                            })
                            .unwrap_or_else(|| "no conflict found".to_string())
                    })
            }
        };
        let error = invalid_resource(
            candidate.object,
            format!(
                "{} routes are refused in namespace {:?}: {reason}. A data plane refuses the \
                 whole snapshot of a namespace that fails its checks, so the resource that \
                 ranks first keeps its routes",
                candidate.object.kind, namespace
            ),
        );
        refusals.push(ObjectRefusal::new(candidate.object, error));
    }

    AdmissionOutcome {
        refusals,
        unresolvable_namespaces,
    }
}
