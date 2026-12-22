//! Claim arbitration between HTTPRoute and GRPCRoute objects.
//!
//! Three rules withdraw a claim, and each one can remove the claim another
//! rule was decided on, so they are settled together:
//!
//! * **Cross-kind.** Gateway API v1.5.1 `GRPCRouteRule`: when an HTTPRoute and
//!   a GRPCRoute attach to one listener with intersecting hostnames, exactly
//!   one **entire** route is accepted there, and rules of the two kinds are
//!   never merged. The decision looks at hostnames only, never at paths or
//!   match predicates, and the loss is confined to that listener.
//! * **Identical claim.** Two routes of one kind with the same listener,
//!   hostname, path and match compete for one dispatch rule.
//! * **Host overlap.** Claims with different hostnames each publish their own
//!   proxy, and the data plane refuses the whole snapshot when two proxies in
//!   one `(namespace, port, path)` route table have hosts that overlap by
//!   [`crate::config::types::ambiguous_path_host_overlap`] (a hostless route
//!   beside a hostnamed one on the same path, for example).
//!
//! A claim that a rule withdrew publishes nothing, so it must not keep another
//! route off a listener, a match, or a route table (issue #8091).
//!
//! # Why one pass settles it
//!
//! Under every rule a claim loses only to an OLDER route
//! ([`compare_route_precedence`]) or to an earlier claim of its own route.
//! [`ClaimSet::arbitrate`] therefore walks the routes once, oldest first: when
//! it reaches a route, every verdict that route's claims depend on is final.
//! The result does not depend on object order, and there is nothing to iterate.
//!
//! # The one relation that is not ordered by age
//!
//! Materialization refuses BOTH sides when two listeners publish the same
//! `(namespace, port, path, hostname)` slot (`conflicting_slot_claim`). A claim
//! on such an ambiguous slot publishes nothing either, so it neither takes a
//! route table slot nor holds its listener, but whether a slot is ambiguous
//! depends on younger claims. [`ClaimSet::settle`] starts from every slot that
//! two listeners claim at all and drops the slots whose surviving claims come
//! from one listener. The set only shrinks, so the rounds are bounded by the
//! number of ambiguous slots, and they are cut off at
//! [`MAX_AMBIGUITY_ROUNDS`]. After the cut-off no slot is presumed ambiguous,
//! which can only withdraw more claims, never publish two that collide.
//!
//! # Cost
//!
//! Each verdict is a lookup in a [`HostnameOwners`] index and costs the number
//! of labels in one hostname, not the number of routes already admitted, so a
//! round is linear in the number of claims.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::ops::Range;

use super::{
    RouteClaimEntry, RouteTableSlotDomain, claims_gateway_route_table, compare_route_precedence,
    wildcard_hostname_suffix,
};
use crate::config_sources::k8s::route_table_admission::dot_ancestors;
use crate::config_sources::k8s::{
    GatewayApiListenerKey, GatewayApiRouteConflict, GatewayApiRouteConflictKey, K8sAccumulator,
    K8sResourceKey,
};

/// Rounds that may still revise the set of ambiguous slots. Each one needs a
/// slot whose ambiguity was itself decided by another ambiguous slot, so real
/// snapshots settle in one or two.
const MAX_AMBIGUITY_ROUNDS: usize = 4;

/// Every claim an HTTPRoute or GRPCRoute loses to another one, with the winner.
pub(super) fn http_family_route_conflicts(
    acc: Option<&K8sAccumulator>,
    entries: &[RouteClaimEntry],
) -> Vec<GatewayApiRouteConflict> {
    let set = ClaimSet::new(acc, entries);
    let losses = set.settle();
    let mut conflicts = Vec::new();
    for route in &set.routes {
        for index in route.claims.clone() {
            if let Some(winner) = losses[index] {
                conflicts.push(GatewayApiRouteConflict {
                    key: set.claims[index].key.clone(),
                    winner: set.routes[winner].resource.clone(),
                    loser: route.resource.clone(),
                });
            }
        }
    }
    conflicts
}

/// Where a claim attaches: the domain of the cross-kind rule, and part of the
/// identity of a claim.
///
/// A route parentRef is a *selector*, not an identity: a wildcard reference
/// (no `sectionName`, no `port`) and a reference pinning a section or port can
/// name the very same listener, and two wildcard references on one Gateway can
/// reach disjoint listeners once `allowedRoutes.kinds` filters them. The
/// resolved listener is therefore the identity wherever one is known, and the
/// literal parentRef is not: two same-kind routes with one match on one
/// listener compete for it whichever way they reference it. Otherwise both
/// would materialize, and the younger one's rules could take over the older
/// one's traffic. The listener key is compared, never its numeric port, so
/// sibling listeners that share a port stay independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClaimListener<'a> {
    /// The accepted Gateway or ListenerSet listener the parentRef resolved to.
    Listener(&'a GatewayApiListenerKey),
    /// No listener identity: the parentless legacy shape, a GAMMA `Service`
    /// parent, or a context-free call without an accumulator. A declared
    /// Gateway parent that resolves no listener contributes no claim at all
    /// when an accumulator is present, so it never reaches this variant.
    ParentRef(&'a str),
}

impl<'a> ClaimListener<'a> {
    fn of(key: &'a GatewayApiRouteConflictKey) -> Self {
        key.listener
            .as_ref()
            .map_or_else(|| Self::ParentRef(key.parent_ref.as_str()), Self::Listener)
    }
}

/// One claim, with every identity arbitration compares interned to an index.
struct Claim<'a> {
    key: &'a GatewayApiRouteConflictKey,
    listener: usize,
    /// Shared by the same-kind claims that are one and the same claim.
    identity: usize,
    /// Whether a rule behind this claim can publish a proxy at all
    /// (`route_publishing_matches`).
    publishes: bool,
    /// The route-table slot the claim publishes into. `None` when it publishes
    /// nothing, and for a GAMMA `Service` parent, which compiles into that
    /// Service's own mesh proxy.
    slot: Option<ClaimSlot>,
}

#[derive(Clone, Copy)]
struct ClaimSlot {
    /// `(namespace, port, path)`.
    table: usize,
    /// `(table, hostname)`.
    id: usize,
    /// The listener publishing it; `None` for a listener-less claim, whichever
    /// parentRef it names.
    listener: Option<usize>,
}

struct ClaimRoute<'a> {
    resource: &'a K8sResourceKey,
    /// `0` for an HTTPRoute, `1` for a GRPCRoute.
    kind: usize,
    claims: Range<usize>,
}

/// Every claim in the snapshot, routes oldest first.
struct ClaimSet<'a> {
    routes: Vec<ClaimRoute<'a>>,
    claims: Vec<Claim<'a>>,
    listeners: usize,
    identities: usize,
    tables: usize,
    slots: usize,
    /// The cross-kind rule can only apply when both kinds are present.
    both_kinds: bool,
}

fn intern<K: Eq + Hash>(indices: &mut HashMap<K, usize>, key: K) -> usize {
    let next = indices.len();
    *indices.entry(key).or_insert(next)
}

impl<'a> ClaimSet<'a> {
    fn new(acc: Option<&K8sAccumulator>, entries: &'a [RouteClaimEntry]) -> Self {
        let mut ordered: Vec<&'a RouteClaimEntry> = entries.iter().collect();
        ordered.sort_by(|left, right| compare_route_precedence(&left.candidate, &right.candidate));

        let mut listeners = HashMap::new();
        let mut identities = HashMap::new();
        let mut tables = HashMap::new();
        let mut slots = HashMap::new();
        let mut routes = Vec::with_capacity(ordered.len());
        let mut claims = Vec::new();
        let mut kinds_present = [false; 2];
        for entry in ordered {
            let resource = &entry.candidate.resource;
            let kind = usize::from(resource.kind == "GRPCRoute");
            kinds_present[kind] = true;
            let first_claim = claims.len();
            for key in &entry.keys {
                let claim_listener = ClaimListener::of(key);
                let listener = intern(&mut listeners, claim_listener);
                let hostname = key.hostname.as_str();
                let publishes = entry
                    .publishing_matches
                    .get(&key.listen_path)
                    .is_some_and(|signatures| signatures.contains(&key.match_signature));
                let slot = (publishes && claims_gateway_route_table(key)).then(|| {
                    let table = intern(&mut tables, RouteTableSlotDomain::of(acc, resource, key));
                    ClaimSlot {
                        table,
                        id: intern(&mut slots, (table, hostname)),
                        listener: key.listener.as_ref().map(|_| listener),
                    }
                });
                claims.push(Claim {
                    key,
                    listener,
                    identity: intern(
                        &mut identities,
                        (
                            kind,
                            claim_listener,
                            hostname,
                            key.listen_path.as_str(),
                            key.match_signature.as_str(),
                        ),
                    ),
                    publishes,
                    slot,
                });
            }
            routes.push(ClaimRoute {
                resource,
                kind,
                claims: first_claim..claims.len(),
            });
        }
        Self {
            routes,
            claims,
            listeners: listeners.len(),
            identities: identities.len(),
            tables: tables.len(),
            slots: slots.len(),
            both_kinds: kinds_present == [true, true],
        }
    }

    /// Arbitrate until the set of ambiguous slots agrees with the claims that
    /// survive (see the module documentation).
    fn settle(&self) -> Vec<Option<usize>> {
        let mut ambiguous = self.ambiguous_slots(|_| true);
        let mut rounds = 0usize;
        loop {
            let losses = self.arbitrate(&ambiguous);
            let still_ambiguous = self.ambiguous_slots(|claim| losses[claim].is_none());
            let mut settled = true;
            for (slot, still) in ambiguous.iter_mut().zip(still_ambiguous) {
                if *slot && !still {
                    *slot = false;
                    settled = false;
                }
            }
            if settled {
                return losses;
            }
            rounds += 1;
            if rounds >= MAX_AMBIGUITY_ROUNDS {
                ambiguous.fill(false);
            }
        }
    }

    /// The slots that the claims `counts` selects publish from two listeners.
    fn ambiguous_slots(&self, counts: impl Fn(usize) -> bool) -> Vec<bool> {
        let mut publisher: Vec<Option<Option<usize>>> = vec![None; self.slots];
        let mut ambiguous = vec![false; self.slots];
        for (index, claim) in self.claims.iter().enumerate() {
            if let Some(slot) = claim.slot
                && counts(index)
            {
                let first = *publisher[slot.id].get_or_insert(slot.listener);
                ambiguous[slot.id] |= first != slot.listener;
            }
        }
        ambiguous
    }

    /// Settle every claim once, oldest route first. Returns, per claim, the
    /// index of the route it lost to.
    fn arbitrate(&self, ambiguous: &[bool]) -> Vec<Option<usize>> {
        let mut verdicts: Vec<Option<usize>> = vec![None; self.claims.len()];
        let mut identity_owners: Vec<Option<usize>> = vec![None; self.identities];
        let mut tables = HostnameOwners::list(self.tables);
        // Per route kind, the hostnames held on each listener.
        let holding_listeners = if self.both_kinds { self.listeners } else { 0 };
        let mut held = [
            HostnameOwners::list(holding_listeners),
            HostnameOwners::list(holding_listeners),
        ];

        for (route_index, route) in self.routes.iter().enumerate() {
            let claims = &self.claims[route.claims.clone()];
            let losses = &mut verdicts[route.claims.clone()];

            if self.both_kinds {
                // Whole-route: one intersecting hostname takes the listener
                // from every claim the route makes on it.
                let other_kind = &held[1 - route.kind];
                let mut lost_listeners: HashMap<usize, usize> = HashMap::new();
                for claim in claims {
                    if let Some(winner) =
                        other_kind[claim.listener].oldest_intersecting(&claim.key.hostname)
                    {
                        lost_listeners
                            .entry(claim.listener)
                            .and_modify(|current| *current = winner.min(*current))
                            .or_insert(winner);
                    }
                }
                for (claim, loss) in claims.iter().zip(losses.iter_mut()) {
                    *loss = lost_listeners.get(&claim.listener).copied();
                }
            }

            for (claim, loss) in claims.iter().zip(losses.iter_mut()) {
                if loss.is_some() {
                    continue;
                }
                if let Some(owner) = identity_owners[claim.identity]
                    && owner != route_index
                {
                    *loss = Some(owner);
                    continue;
                }
                if let Some(slot) = claim.slot.filter(|slot| !ambiguous[slot.id]) {
                    // The route's own earlier claims are in the table too: one
                    // route attached to a hostless and a hostnamed listener
                    // that share a port, or declaring two overlapping wildcard
                    // hostnames, would otherwise publish two proxies the data
                    // plane refuses together.
                    let table = &mut tables[slot.table];
                    *loss = table.oldest_overlapping(&claim.key.hostname);
                    if loss.is_some() {
                        continue;
                    }
                    table.insert(&claim.key.hostname, route_index);
                }
                identity_owners[claim.identity] = Some(route_index);
            }

            if self.both_kinds {
                // A claim holds its listener while it serves something there. A
                // rule that can publish nothing still attaches the route to the
                // listener, but only as long as the route has no publishing
                // claim on that hostname whose fate decides it.
                let publishing: HashSet<(usize, &str)> = claims
                    .iter()
                    .filter(|claim| claim.publishes)
                    .map(|claim| (claim.listener, claim.key.hostname.as_str()))
                    .collect();
                let own_kind = &mut held[route.kind];
                for (claim, loss) in claims.iter().zip(losses.iter()) {
                    let holds = if claim.publishes {
                        !claim.slot.is_some_and(|slot| ambiguous[slot.id])
                    } else {
                        !publishing.contains(&(claim.listener, claim.key.hostname.as_str()))
                    };
                    if loss.is_none() && holds {
                        own_kind[claim.listener].insert(&claim.key.hostname, route_index);
                    }
                }
            }
        }
        verdicts
    }
}

/// The oldest route holding each hostname, indexed so that finding one that
/// overlaps a given hostname never scans the hostnames already held.
///
/// Routes must be inserted oldest first: an entry keeps the first route that
/// reached it. `*` is the catch-all hostname.
#[derive(Default)]
struct HostnameOwners<'a> {
    catch_all: Option<usize>,
    /// The oldest holder of any hostname other than the catch-all.
    specific: Option<usize>,
    exact: HashMap<&'a str, usize>,
    /// `*.suffix`, keyed by `suffix`.
    wildcard: HashMap<&'a str, usize>,
    /// Suffix -> the oldest exact hostname strictly below it.
    exact_below: HashMap<&'a str, usize>,
    /// Suffix -> the oldest wildcard hostname strictly below it.
    wildcard_below: HashMap<&'a str, usize>,
}

fn oldest<const N: usize>(owners: [Option<usize>; N]) -> Option<usize> {
    owners.into_iter().flatten().min()
}

impl<'a> HostnameOwners<'a> {
    fn list(count: usize) -> Vec<Self> {
        std::iter::repeat_with(Self::default).take(count).collect()
    }

    fn insert(&mut self, hostname: &'a str, owner: usize) {
        if hostname == "*" {
            self.catch_all.get_or_insert(owner);
            return;
        }
        self.specific.get_or_insert(owner);
        let (owners, below, name) = match wildcard_hostname_suffix(hostname) {
            Some(suffix) => (&mut self.wildcard, &mut self.wildcard_below, suffix),
            None => (&mut self.exact, &mut self.exact_below, hostname),
        };
        owners.entry(name).or_insert(owner);
        for ancestor in dot_ancestors(name) {
            below.entry(ancestor).or_insert(owner);
        }
    }

    /// The oldest wildcard strictly above `name` (`*.example.com` for
    /// `app.example.com` or for the suffix of `*.app.example.com`).
    fn wildcard_above(&self, name: &str) -> Option<usize> {
        dot_ancestors(name)
            .filter_map(|ancestor| self.wildcard.get(ancestor).copied())
            .min()
    }

    /// The oldest holder whose hostname intersects `hostname`, with the
    /// wildcard rules of `intersect_hostnames`.
    fn oldest_intersecting(&self, hostname: &str) -> Option<usize> {
        if hostname == "*" {
            return oldest([self.catch_all, self.specific]);
        }
        match wildcard_hostname_suffix(hostname) {
            Some(suffix) => oldest([
                self.catch_all,
                self.wildcard.get(suffix).copied(),
                self.wildcard_above(suffix),
                self.wildcard_below.get(suffix).copied(),
                self.exact_below.get(suffix).copied(),
            ]),
            None => oldest([
                self.catch_all,
                self.exact.get(hostname).copied(),
                self.wildcard_above(hostname),
            ]),
        }
    }

    /// The oldest holder of a DIFFERENT hostname that the data plane refuses
    /// beside `hostname` in one route table
    /// ([`crate::config::types::ambiguous_path_host_overlap`]): the catch-all
    /// beside anything, and nested wildcards. An exact hostname under a
    /// wildcard is not ambiguous, because the router tries exact hosts first.
    /// The same hostname is not an overlap either: on one listener the claims
    /// merge into one proxy, and on two the slot is ambiguous.
    fn oldest_overlapping(&self, hostname: &str) -> Option<usize> {
        if hostname == "*" {
            return self.specific;
        }
        match wildcard_hostname_suffix(hostname) {
            Some(suffix) => oldest([
                self.catch_all,
                self.wildcard_above(suffix),
                self.wildcard_below.get(suffix).copied(),
            ]),
            None => self.catch_all,
        }
    }
}
