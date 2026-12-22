//! Size admission for the `mesh_route_dispatch` configurations that several
//! HTTPRoutes or GRPCRoutes merge into.
//!
//! Routes on one listener that share a host and path merge into one proxy and
//! one dispatch plugin, whose configuration a data plane refuses above
//! [`MAX_PLUGIN_CONFIG_SIZE`]. Routes are admitted in one global order
//! ([`compare_route_precedence`]) across every overflowing proxy, so an older
//! route is never displaced by a newer one, and the newer route that would
//! overflow a proxy is refused as a whole.
//!
//! # Refusing many routes in one translation pass
//!
//! A refused object changes the snapshot, so the translation runs again without
//! it. Refusing one route per pass would cost one full translation per route.
//! The outcome must still be the one that refusing a single route at a time
//! would reach, and removing a route can change more than the size of its own
//! proxies: a claim it had beaten comes back and may beat others in turn, a
//! slot it kept ambiguous is served again, or a proxy takes the backend
//! transport of the next route. [`RefusalEffects`] tracks what is no longer
//! decidable after each refusal, and a [`DispatchRefusalRound::Exact`] round
//! leaves that to the next pass.
//!
//! # Bound
//!
//! Every exact round refuses at least one route, but a snapshot can be shaped
//! so that it refuses only one. At most [`MAX_EXACT_DISPATCH_REFUSAL_ROUNDS`]
//! rounds are exact. The next one is [`DispatchRefusalRound::Final`]: it admits
//! routes oldest first and refuses every newer route that does not fit, without
//! leaving anything open. The verdicts of that pass are then kept
//! ([`SettledRouteArbitration`]): the claims that the refused routes had beaten
//! stay withdrawn, so no later pass publishes a claim the final round did not
//! count, every merged configuration fits, and the next pass completes. Size
//! admission therefore adds at most `MAX_EXACT_DISPATCH_REFUSAL_ROUNDS + 1`
//! passes to a translation, whatever the number of routes. Nothing is carried
//! into the next translation, so the outcome depends on the snapshot only.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use serde_json::Value;

use super::{
    GatewayApiRouteConflictCandidate, RouteTableSlotDomain, compare_route_precedence,
    parse_k8s_timestamp, route_proxy_listener,
};
use crate::config::db_backend::NamespacedResourceId;
use crate::config::types::{BackendScheme, MAX_PLUGIN_CONFIG_SIZE};
use crate::config_sources::k8s::{
    DispatchProxyContribution, GatewayApiListenerKey, GatewayApiRouteAttachment,
    GatewayApiRouteConflict, K8sAccumulator, K8sObject, K8sResourceKey, K8sTranslateError,
    UNSUPPORTED_SHAPE_MARKER, invalid_resource, is_gateway_api_route_kind,
    mesh_route_dispatch_envelope_bytes, mesh_route_dispatch_published_config_bytes,
    namespaced_resource_key,
};

/// Dispatch-refusal rounds of one translation that may leave a proxy to the
/// next pass. Snapshots settle in one or two; see the module documentation.
const MAX_EXACT_DISPATCH_REFUSAL_ROUNDS: usize = 4;

/// How far one round of dispatch refusals may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DispatchRefusalRound {
    /// Refuse only the routes that refusing one route at a time would refuse
    /// too, and leave everything else to the next pass.
    Exact,
    /// Refuse every newer route that does not fit beside the older ones.
    Final,
}

impl DispatchRefusalRound {
    /// The round that follows `completed` earlier rounds of one translation.
    pub(crate) fn after(completed: usize) -> Self {
        if completed < MAX_EXACT_DISPATCH_REFUSAL_ROUNDS {
            Self::Exact
        } else {
            Self::Final
        }
    }
}

/// The arbitration outcome of the pass that ended in a
/// [`DispatchRefusalRound::Final`] round, kept for the rest of the translation.
///
/// A later pass translates a subset of the same objects. With these verdicts it
/// publishes a subset of the same claims, so it can neither overflow a proxy
/// the final round admitted nor uncover another claim to refuse.
#[derive(Debug)]
pub(crate) struct SettledRouteArbitration {
    conflicts: Vec<GatewayApiRouteConflict>,
    /// Every route claim that was served: the proxy id it derives, and the route
    /// that id belongs to.
    served_route_proxies: HashMap<NamespacedResourceId, K8sResourceKey>,
    transport_refused: HashSet<GatewayApiRouteAttachment>,
}

impl SettledRouteArbitration {
    pub(crate) fn capture(acc: K8sAccumulator) -> Self {
        let proxy_sources = acc.proxy_sources;
        let served_by = acc.gateway_api_route_proxy_served_by;
        Self {
            conflicts: acc.gateway_api_route_conflicts,
            served_route_proxies: acc
                .gateway_api_route_proxy_owners
                .into_iter()
                .filter(|(claimed, _)| {
                    served_by
                        .get(claimed)
                        .is_some_and(|serving| proxy_sources.contains_key(serving))
                })
                .collect(),
            transport_refused: acc.gateway_api_transport_refused_route_attachments,
        }
    }

    /// The recorded conflicts whose loser is still being translated.
    pub(crate) fn conflicts_among(&self, objects: &[&K8sObject]) -> Vec<GatewayApiRouteConflict> {
        let included: HashSet<K8sResourceKey> = objects
            .iter()
            .filter(|object| is_gateway_api_route_kind(&object.kind))
            .map(|object| K8sResourceKey::from_object(object))
            .collect();
        self.conflicts
            .iter()
            .filter(|conflict| included.contains(&conflict.loser))
            .cloned()
            .collect()
    }

    /// Whether the claim of `route` that derives `proxy` was served.
    pub(crate) fn serves(&self, proxy: &NamespacedResourceId, route: &K8sResourceKey) -> bool {
        self.served_route_proxies.get(proxy) == Some(route)
    }

    /// Whether a withdrawn claim was refused for its backend transport rather
    /// than for a route-table slot, so status keeps naming the reason.
    pub(crate) fn refused_for_transport(&self, attachments: &[GatewayApiRouteAttachment]) -> bool {
        attachments
            .iter()
            .any(|attachment| self.transport_refused.contains(attachment))
    }
}

/// Merged size of the routes admitted on one proxy so far.
///
/// Contributions are purely additive per route: rule bytes and rule count only
/// grow, and `has_default` only flips `false -> true`, which grows the JSON
/// envelope from 36 to 37 bytes.
#[derive(Default)]
struct DispatchBudget {
    rule_bytes: usize,
    rule_count: usize,
    has_default: bool,
}

impl DispatchBudget {
    fn projected_bytes(&self, added: &DispatchProxyContribution) -> usize {
        let rule_count = self.rule_count.saturating_add(added.rule_json_bytes.len());
        if rule_count == 0 {
            return 0;
        }
        let added_bytes: usize = added.rule_json_bytes.iter().copied().sum();
        let reject_unmatched = !(self.has_default || added.has_default);
        mesh_route_dispatch_envelope_bytes(reject_unmatched)
            .saturating_add(self.rule_bytes)
            .saturating_add(added_bytes)
            .saturating_add(rule_count.saturating_sub(1))
    }

    fn admit(&mut self, added: &DispatchProxyContribution) {
        let added_bytes: usize = added.rule_json_bytes.iter().copied().sum();
        self.rule_bytes = self.rule_bytes.saturating_add(added_bytes);
        self.rule_count = self.rule_count.saturating_add(added.rule_json_bytes.len());
        self.has_default |= added.has_default;
    }
}

/// One HTTPRoute or GRPCRoute of the snapshot.
struct DispatchRoute<'a> {
    candidate: GatewayApiRouteConflictCandidate,
    object: &'a K8sObject,
    /// Position in translation order, which decides the route whose proxy the
    /// others merge into.
    object_index: usize,
}

/// What one route contributes to each proxy that serves it.
type Contributions<'a> = Vec<(&'a NamespacedResourceId, &'a DispatchProxyContribution)>;

/// The merged route proxies whose dispatch configuration is over the limit.
fn overflowing_dispatch_proxies(acc: &K8sAccumulator) -> HashSet<&NamespacedResourceId> {
    acc.config
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.plugin_name == "mesh_route_dispatch")
        .filter_map(|plugin| {
            let key = namespaced_resource_key(&plugin.namespace, plugin.proxy_id.as_deref()?)?;
            let (proxy, _) = acc
                .gateway_api_dispatch_proxy_contributions
                .get_key_value(&key)?;
            let rules = plugin
                .config
                .get("rules")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let reject_unmatched = plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let bytes = mesh_route_dispatch_published_config_bytes(rules, reject_unmatched);
            (bytes > MAX_PLUGIN_CONFIG_SIZE).then_some(proxy)
        })
        .collect()
}

/// Refuse the newer Gateway API route(s) whose contribution pushes a merged
/// `mesh_route_dispatch` plugin config over [`MAX_PLUGIN_CONFIG_SIZE`]. See the
/// module documentation for the order, the rounds, and their bound.
pub(crate) fn refuse_oversized_mesh_route_dispatch_owners(
    acc: &K8sAccumulator,
    objects: &[&K8sObject],
    round: DispatchRefusalRound,
) -> Vec<K8sTranslateError> {
    let overflowing = overflowing_dispatch_proxies(acc);
    if overflowing.is_empty() {
        return Vec::new();
    }

    let mut routes: Vec<DispatchRoute<'_>> = objects
        .iter()
        .enumerate()
        .filter(|(_, object)| matches!(object.kind.as_str(), "HTTPRoute" | "GRPCRoute"))
        .map(|(object_index, object)| DispatchRoute {
            candidate: GatewayApiRouteConflictCandidate {
                resource: K8sResourceKey::from_object(object),
                creation_timestamp: object
                    .metadata
                    .creation_timestamp
                    .as_deref()
                    .and_then(parse_k8s_timestamp),
            },
            object,
            object_index,
        })
        .collect();
    routes.sort_by(|left, right| compare_route_precedence(&left.candidate, &right.candidate));
    let positions: HashMap<&K8sResourceKey, usize> = routes
        .iter()
        .enumerate()
        .map(|(position, route)| (&route.candidate.resource, position))
        .collect();

    // Every proxy of every route, not only the overflowing ones: what happens
    // on the others can decide whether a route stays admitted.
    let mut proxies: Vec<_> = acc
        .gateway_api_dispatch_proxy_contributions
        .iter()
        .collect();
    proxies.sort_by(|(left, _), (right, _)| {
        (&left.namespace, &left.id).cmp(&(&right.namespace, &right.id))
    });
    let mut contributions: Vec<Contributions<'_>> = vec![Vec::new(); routes.len()];
    for (proxy, by_route) in proxies {
        for (route, contribution) in by_route {
            if let Some(&position) = positions.get(route) {
                contributions[position].push((proxy, contribution));
            }
        }
    }

    let mut budgets: HashMap<&NamespacedResourceId, DispatchBudget> = overflowing
        .iter()
        .map(|proxy| (*proxy, DispatchBudget::default()))
        .collect();
    let mut effects = match round {
        DispatchRefusalRound::Exact => Some(RefusalEffects::new(
            acc,
            &routes,
            &positions,
            &contributions,
        )),
        DispatchRefusalRound::Final => None,
    };
    let mut refusals = Vec::new();
    for (position, route) in routes.iter().enumerate() {
        let overflow = contributions[position]
            .iter()
            .find_map(|&(proxy, contribution)| {
                if effects
                    .as_ref()
                    .is_some_and(|effects| effects.undecidable(proxy, position))
                {
                    return None;
                }
                let projected = budgets.get(proxy)?.projected_bytes(contribution);
                (projected > MAX_PLUGIN_CONFIG_SIZE).then_some((proxy, projected))
            });
        if let Some((proxy, projected)) = overflow {
            refusals.push(invalid_resource(
                route.object,
                format!(
                    "{} merged mesh_route_dispatch configuration in namespace {:?} \
                     {UNSUPPORTED_SHAPE_MARKER}: adding this route would bring the plugin \
                     config to {projected} bytes, exceeding the {MAX_PLUGIN_CONFIG_SIZE}-byte \
                     limit",
                    route.object.kind, proxy.namespace
                ),
            ));
            if let Some(effects) = effects.as_mut() {
                effects.record_refusal(position);
            }
            continue;
        }
        // A route that may yet be refused is not counted: the budgets stay a
        // lower bound, so a route that overflows them overflows in any case.
        if effects
            .as_mut()
            .is_some_and(|effects| effects.record_open_admission(position))
        {
            continue;
        }
        for &(proxy, contribution) in &contributions[position] {
            if let Some(budget) = budgets.get_mut(proxy) {
                budget.admit(contribution);
            }
        }
    }
    refusals
}

/// The part of a snapshot that arbitration can reach from one claim: every rule
/// runs between claims on one listen port of one serving namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PortScope {
    namespace: String,
    listen_port: Option<u16>,
}

struct PublishedProxy {
    scope: PortScope,
    backend_scheme: Option<BackendScheme>,
}

/// A claim that comes back when the route that beat it is refused.
struct BeatenClaim<'a> {
    loser: usize,
    scope: PortScope,
    /// The published proxy the claim would merge into, if there is one.
    merges_into: Option<&'a NamespacedResourceId>,
}

/// The routes claiming one ambiguous slot from one listener.
struct SlotClaimants {
    /// Not refused so far.
    remaining: usize,
    /// Certain to keep their claim in every later round.
    certain: usize,
}

/// A route-table slot refused because two listeners claim it.
struct AmbiguousSlot {
    scope: PortScope,
    listeners: Vec<SlotClaimants>,
}

impl AmbiguousSlot {
    /// Whether the claims of ONE listener may be all that is left, so that the
    /// slot is served again.
    fn may_be_served(&self) -> bool {
        let certain = self
            .listeners
            .iter()
            .filter(|claimants| claimants.certain > 0)
            .count();
        certain <= 1
            && self
                .listeners
                .iter()
                .any(|claimants| claimants.remaining > 0)
    }
}

/// The routes that could give a merged proxy its backend transport, in
/// translation order.
struct TransportSuccession {
    /// `(route, whether the proxy would keep its current scheme)`.
    claims: Vec<(usize, bool)>,
    next: usize,
    /// Whether any claim would change the scheme.
    mixed: bool,
}

/// What the refusals of the current round leave undecided.
///
/// Positions are indices into the routes in precedence order. A withdrawn claim
/// only ever lost to an older route, so what comes back after a refusal can
/// only change the verdict of routes from the returning route onwards. Two
/// relations are not ordered by age and reopen everything they touch: a slot
/// that two listeners claim is refused for both, and a merged proxy takes its
/// transport from the first route translated.
///
/// A route whose verdict is open may be refused in a later round, so the claims
/// it beat are open as well. That is how an effect on one port reaches another.
struct RefusalEffects<'a> {
    acc: &'a K8sAccumulator,
    routes: &'a [DispatchRoute<'a>],
    positions: &'a HashMap<&'a K8sResourceKey, usize>,
    contributions: &'a [Contributions<'a>],
    published: HashMap<&'a NamespacedResourceId, PublishedProxy>,
    /// Route -> the claims it beat.
    beaten_by: HashMap<usize, Vec<BeatenClaim<'a>>>,
    ambiguous_slots: Vec<AmbiguousSlot>,
    /// Route -> `(ambiguous slot, listener)` indices of its claims.
    ambiguous_claims: HashMap<usize, Vec<(usize, usize)>>,
    /// Route -> the ports where the backstop withdrew a proxy that overlaps one
    /// of its own.
    overlap_refusals: HashMap<usize, Vec<PortScope>>,
    /// Ports where a returning claim can make a slot ambiguous or free one.
    ambiguity_prone: HashSet<PortScope>,
    /// Routes with a published or withdrawn claim on each port, oldest first.
    routes_on_port: HashMap<PortScope, Vec<usize>>,
    /// A BackendTLSPolicy is present, so routes can differ in transport.
    transports_differ: bool,
    successions: HashMap<&'a NamespacedResourceId, TransportSuccession>,

    refused: Vec<bool>,
    /// Routes that may still be refused in a later round.
    open: Vec<bool>,
    /// Routes already reached by the round whose possible removal has still to
    /// be tracked.
    pending: Vec<usize>,
    /// Nothing can be decided on these ports from this position onwards.
    undecidable_from: HashMap<PortScope, usize>,
    /// Nothing can be decided on these proxies.
    undecidable_proxies: HashSet<&'a NamespacedResourceId>,
    /// The budget of these proxies is a lower bound from this position onwards.
    lower_bound_from: HashMap<&'a NamespacedResourceId, usize>,
}

/// Move the position from which `key` is open towards the older routes. Returns
/// the previous position when it moved.
fn open_from<K: Eq + Hash>(open: &mut HashMap<K, usize>, key: K, position: usize) -> Option<usize> {
    let current = open.entry(key).or_insert(usize::MAX);
    (position < *current).then(|| std::mem::replace(current, position))
}

impl<'a> RefusalEffects<'a> {
    fn new(
        acc: &'a K8sAccumulator,
        routes: &'a [DispatchRoute<'a>],
        positions: &'a HashMap<&'a K8sResourceKey, usize>,
        contributions: &'a [Contributions<'a>],
    ) -> Self {
        type RouteSlot<'s> = (RouteTableSlotDomain, &'s str);
        type MergeTarget<'s> = (RouteSlot<'s>, Option<&'s GatewayApiListenerKey>, &'s str);

        let mut published: HashMap<&'a NamespacedResourceId, PublishedProxy> = HashMap::new();
        let mut slot_listeners: HashMap<RouteSlot<'a>, Option<&'a GatewayApiListenerKey>> =
            HashMap::new();
        let mut merge_targets: HashMap<MergeTarget<'a>, &'a NamespacedResourceId> = HashMap::new();
        for proxy in &acc.config.proxies {
            let Some(key) = namespaced_resource_key(&proxy.namespace, &proxy.id) else {
                continue;
            };
            let Some((proxy_key, _)) = acc
                .gateway_api_dispatch_proxy_contributions
                .get_key_value(&key)
            else {
                continue;
            };
            published.insert(
                proxy_key,
                PublishedProxy {
                    scope: PortScope {
                        namespace: proxy.namespace.clone(),
                        listen_port: proxy.listen_port,
                    },
                    backend_scheme: proxy.backend_scheme,
                },
            );
            let hostname = match proxy.hosts.as_slice() {
                [] => "*",
                [hostname] => hostname.as_str(),
                // A route proxy serves exactly one conflict hostname.
                _ => continue,
            };
            let (Some(listen_path), Some(kind)) = (
                proxy.listen_path.as_ref(),
                acc.gateway_api_route_proxy_kinds.get(proxy_key),
            ) else {
                continue;
            };
            let slot = (
                RouteTableSlotDomain {
                    namespace: proxy.namespace.clone(),
                    listen_port: proxy.listen_port,
                    listen_path: listen_path.clone(),
                },
                hostname,
            );
            let listener = route_proxy_listener(acc, proxy);
            slot_listeners.insert(slot.clone(), listener);
            merge_targets.insert((slot, listener, kind.as_str()), proxy_key);
        }

        let mut ambiguity_prone = HashSet::new();
        let mut routes_on_port: HashMap<PortScope, Vec<usize>> = HashMap::new();
        let mut beaten_by: HashMap<usize, Vec<BeatenClaim<'a>>> = HashMap::new();
        for conflict in &acc.gateway_api_route_conflicts {
            let (Some(&winner), Some(&loser)) = (
                positions.get(&conflict.winner),
                positions.get(&conflict.loser),
            ) else {
                continue;
            };
            let key = &conflict.key;
            let table = RouteTableSlotDomain::of(Some(acc), &conflict.loser, key);
            let scope = PortScope {
                namespace: table.namespace.clone(),
                listen_port: table.listen_port,
            };
            let slot = (table, key.hostname.as_str());
            if slot_listeners
                .get(&slot)
                .is_some_and(|listener| *listener != key.listener.as_ref())
            {
                ambiguity_prone.insert(scope.clone());
            }
            routes_on_port.entry(scope.clone()).or_default().push(loser);
            // A route can also lose a claim to an earlier claim of its own,
            // which goes with it.
            if winner == loser {
                continue;
            }
            let merges_into = if conflict.winner.kind == conflict.loser.kind {
                merge_targets
                    .get(&(slot, key.listener.as_ref(), conflict.loser.kind.as_str()))
                    .copied()
            } else {
                None
            };
            beaten_by.entry(winner).or_default().push(BeatenClaim {
                loser,
                scope,
                merges_into,
            });
        }

        let mut ambiguous_slots: Vec<AmbiguousSlot> = Vec::new();
        let mut ambiguous_claims: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
        for (slot, by_listener) in &acc.gateway_api_refused_route_slot_claims {
            let scope = PortScope {
                namespace: slot.namespace.clone(),
                listen_port: slot.listen_port,
            };
            ambiguity_prone.insert(scope.clone());
            let on_port = routes_on_port.entry(scope.clone()).or_default();
            let mut listeners = Vec::with_capacity(by_listener.len());
            for claiming in by_listener.values() {
                let claiming: Vec<usize> = claiming
                    .iter()
                    .filter_map(|route| positions.get(route).copied())
                    .collect();
                for &position in &claiming {
                    ambiguous_claims
                        .entry(position)
                        .or_default()
                        .push((ambiguous_slots.len(), listeners.len()));
                }
                listeners.push(SlotClaimants {
                    remaining: claiming.len(),
                    certain: claiming.len(),
                });
                on_port.extend(claiming);
            }
            ambiguous_slots.push(AmbiguousSlot { scope, listeners });
        }

        let mut overlap_refusals: HashMap<usize, Vec<PortScope>> = HashMap::new();
        for refusal in &acc.gateway_api_overlap_refusals {
            let scope = PortScope {
                namespace: refusal.namespace.clone(),
                listen_port: refusal.listen_port,
            };
            let position_of = |route: &K8sResourceKey| positions.get(route).copied();
            for position in refusal.kept_routes.iter().filter_map(position_of) {
                overlap_refusals
                    .entry(position)
                    .or_default()
                    .push(scope.clone());
            }
            routes_on_port
                .entry(scope)
                .or_default()
                .extend(refusal.withdrawn_routes.iter().filter_map(position_of));
        }

        for (proxy, refused) in &acc.gateway_api_transport_refused_claims {
            if let Some(proxy) = published.get(proxy) {
                routes_on_port
                    .entry(proxy.scope.clone())
                    .or_default()
                    .extend(
                        refused
                            .iter()
                            .filter_map(|route| positions.get(route).copied()),
                    );
            }
        }
        for (position, contributed) in contributions.iter().enumerate() {
            for &(proxy, _) in contributed {
                if let Some(proxy) = published.get(proxy) {
                    routes_on_port
                        .entry(proxy.scope.clone())
                        .or_default()
                        .push(position);
                }
            }
        }
        for on_port in routes_on_port.values_mut() {
            on_port.sort_unstable();
            on_port.dedup();
        }

        Self {
            acc,
            routes,
            positions,
            contributions,
            published,
            beaten_by,
            ambiguous_slots,
            ambiguous_claims,
            overlap_refusals,
            ambiguity_prone,
            routes_on_port,
            transports_differ: !acc.backend_tls_policies.is_empty(),
            successions: HashMap::new(),
            refused: vec![false; routes.len()],
            open: vec![false; routes.len()],
            pending: Vec::new(),
            undecidable_from: HashMap::new(),
            undecidable_proxies: HashSet::new(),
            lower_bound_from: HashMap::new(),
        }
    }

    /// Whether the claims on `proxy` can still change for the route at
    /// `position`, so that this round cannot refuse it there.
    fn undecidable(&self, proxy: &NamespacedResourceId, position: usize) -> bool {
        self.undecidable_proxies.contains(proxy)
            || self
                .published
                .get(proxy)
                .and_then(|published| self.undecidable_from.get(&published.scope))
                .is_some_and(|from| *from <= position)
    }

    /// Track the refusal of the route at `position`.
    fn record_refusal(&mut self, position: usize) {
        self.refused[position] = true;
        self.track_removal(position, position);
        self.track_pending(position);
    }

    /// Track the route at `position`, which fits now. Returns whether it may
    /// still be refused in a later round, in which case it must not be counted.
    fn record_open_admission(&mut self, position: usize) -> bool {
        let open = self.open[position]
            || self.contributions[position].iter().any(|&(proxy, _)| {
                self.undecidable(proxy, position)
                    || self
                        .lower_bound_from
                        .get(proxy)
                        .is_some_and(|from| *from <= position)
            });
        if open {
            self.leave_open(position, position);
            self.track_removal(position, position);
            self.track_pending(position);
        }
        open
    }

    fn track_pending(&mut self, current: usize) {
        while let Some(route) = self.pending.pop() {
            self.track_removal(route, current);
        }
    }

    /// Record that `route` may be refused in a later round, while the current
    /// round is at `current`. A budget it does not count towards yet stays a
    /// lower bound without it. A budget it already counts towards may be too
    /// high, so nothing more can be decided on that proxy.
    fn leave_open(&mut self, route: usize, current: usize) {
        if self.refused[route] || std::mem::replace(&mut self.open[route], true) {
            return;
        }
        let contributions = self.contributions;
        for &(proxy, _) in &contributions[route] {
            if route < current {
                self.undecidable_proxies.insert(proxy);
            } else {
                open_from(&mut self.lower_bound_from, proxy, route);
            }
        }
        // A route the round has not reached is tracked when it does.
        if route < current {
            self.pending.push(route);
        }
    }

    /// Nothing on `scope` can be decided for the routes from `from` onwards,
    /// and each of them may be admitted or refused differently because of it.
    fn open_port(&mut self, scope: &PortScope, from: usize, current: usize) {
        let Some(previous) = open_from(&mut self.undecidable_from, scope.clone(), from) else {
            return;
        };
        let affected: Vec<usize> = self
            .routes_on_port
            .get(scope)
            .map(|routes| {
                let start = routes.partition_point(|route| *route < from);
                let end = routes.partition_point(|route| *route < previous);
                routes[start..end].to_vec()
            })
            .unwrap_or_default();
        for route in affected {
            self.leave_open(route, current);
        }
    }

    /// Track what the removal of `route` from the snapshot changes for the
    /// others: certain when the route is refused, possible while it is open.
    /// Runs once per route.
    fn track_removal(&mut self, route: usize, current: usize) {
        let certain = self.refused[route];
        let (acc, routes, contributions) = (self.acc, self.routes, self.contributions);
        let resource = &routes[route].candidate.resource;

        for claim in self.beaten_by.remove(&route).unwrap_or_default() {
            // An identical claim takes over exactly what the removed route had
            // on that proxy: the same listener, host, and path. It only adds
            // its own rules there, for the routes the round has yet to reach.
            let merges_into = claim.merges_into.filter(|proxy| {
                !self.transports_differ
                    && claim.loser > current
                    && acc
                        .gateway_api_dispatch_proxy_contributions
                        .get(*proxy)
                        .is_some_and(|by_route| by_route.contains_key(resource))
            });
            if let Some(proxy) = merges_into {
                open_from(&mut self.lower_bound_from, proxy, claim.loser);
                self.leave_open(claim.loser, current);
                continue;
            }
            let from = if self.transports_differ || self.ambiguity_prone.contains(&claim.scope) {
                0
            } else {
                claim.loser
            };
            self.open_port(&claim.scope, from, current);
        }

        // A slot stays refused while two listeners still claim it.
        let slot_claims = self.ambiguous_claims.remove(&route).unwrap_or_default();
        for &(slot, listener) in &slot_claims {
            let claimants = &mut self.ambiguous_slots[slot].listeners[listener];
            claimants.certain = claimants.certain.saturating_sub(1);
            if certain {
                claimants.remaining = claimants.remaining.saturating_sub(1);
            }
        }
        for (slot, _) in slot_claims {
            if self.ambiguous_slots[slot].may_be_served() {
                let scope = self.ambiguous_slots[slot].scope.clone();
                self.open_port(&scope, 0, current);
            }
        }

        for scope in self.overlap_refusals.remove(&route).unwrap_or_default() {
            self.open_port(&scope, 0, current);
        }

        if self.transports_differ {
            for &(proxy, _) in &contributions[route] {
                if self.transport_may_change(proxy, certain)
                    && self.undecidable_proxies.insert(proxy)
                {
                    for sharing in self.routes_on_proxy(proxy) {
                        self.leave_open(sharing, current);
                    }
                }
            }
        }
    }

    /// The routes merged into `proxy` and those refused there because of its
    /// transport.
    fn routes_on_proxy(&self, proxy: &NamespacedResourceId) -> Vec<usize> {
        let merged = self
            .acc
            .gateway_api_dispatch_proxy_contributions
            .get(proxy)
            .into_iter()
            .flat_map(|by_route| by_route.keys());
        let refused = self
            .acc
            .gateway_api_transport_refused_claims
            .get(proxy)
            .into_iter()
            .flatten();
        merged
            .chain(refused)
            .filter_map(|route| self.positions.get(route).copied())
            .collect()
    }

    /// Whether `proxy` takes another backend scheme once a route is removed from
    /// it. A merged proxy keeps the scheme of the first route translated into
    /// it, and refuses the claims that dial over another one. While the removal
    /// is only possible, any claim with another scheme may come first.
    fn transport_may_change(&mut self, proxy: &'a NamespacedResourceId, certain: bool) -> bool {
        let (acc, routes, positions) = (self.acc, self.routes, self.positions);
        let scheme = self
            .published
            .get(proxy)
            .and_then(|published| published.backend_scheme);
        let succession = self.successions.entry(proxy).or_insert_with(|| {
            let merged = acc
                .gateway_api_dispatch_proxy_contributions
                .get(proxy)
                .into_iter()
                .flatten()
                .map(|(route, contribution)| (route, contribution.backend_scheme == scheme));
            let refused = acc
                .gateway_api_transport_refused_claims
                .get(proxy)
                .into_iter()
                .flatten()
                .map(|route| (route, false));
            let mut claims: Vec<(usize, bool)> = merged
                .chain(refused)
                .filter_map(|(route, keeps)| Some((*positions.get(route)?, keeps)))
                .collect();
            claims.sort_by_key(|&(route, keeps)| (routes[route].object_index, keeps));
            let mixed = claims.iter().any(|&(_, keeps)| !keeps);
            TransportSuccession {
                claims,
                next: 0,
                mixed,
            }
        });
        if !certain {
            return succession.mixed;
        }
        while let Some(&(route, keeps)) = succession.claims.get(succession.next) {
            if !self.refused[route] {
                return !keeps;
            }
            succession.next += 1;
        }
        false
    }
}
