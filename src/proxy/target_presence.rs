//! Whether the target of a long-lived datagram session is still in the pool of
//! its route.
//!
//! A CONNECT-UDP tunnel and a UDP or DTLS proxy session each hold one connected
//! backend socket for as long as the client keeps sending, and the socket does
//! not notice when its target leaves the route's pool. [`TargetPresence`] holds
//! the rule both protocols end such a session by:
//!
//! * a reload changed the pool since the last check, and the target is not in
//!   it: at this check;
//! * only service discovery left it out: after [`DISCOVERY_WITHDRAWAL_GRACE`] of
//!   continuous absence. A target that returns earlier keeps the session, also
//!   when it left again before the next check, and a reload that does not change
//!   the pool neither shortens nor restarts the wait.
//!
//! Both protocols also end a session whose target is still listed but now
//! requires a transport that the session's plain UDP socket cannot provide. That
//! happens at the next check, whether configuration or service discovery changed
//! the target, and it is not part of [`TargetPresence`].
//!
//! Load-balancer health, passive ejection, and SRV priority do not change which
//! targets a pool has, so they never end a session.
//!
//! [`SessionTarget`] applies the rule to a UDP or DTLS proxy session. Only the
//! listener's periodic cleanup checks it; nothing here is on a datagram path.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::types::Proxy;
use crate::load_balancer::{LoadBalancer, LoadBalancerCacheInner};
use crate::proxy::backend_dispatch::direct_socket_transport_refusal;
use crate::request_epoch::RequestEpoch;

/// How long service discovery may leave a live session's target out of the
/// route's pool before the session ends.
///
/// This is two default poll intervals (30 seconds each). A target that one
/// answer missed is back with the next one, so the session ends only when a
/// second answer in a row leaves the target out. It is not longer because the
/// address of a withdrawn target can be given to another workload.
pub const DISCOVERY_WITHDRAWAL_GRACE: Duration = Duration::from_secs(60);

/// What configuration contributes to a route's pool. While it is equal, the pool
/// changes only through the targets service discovery finds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfiguredPool {
    /// `LoadBalancer::pool_revision` of the route's upstream.
    upstream_revision: u64,
    subset: Option<String>,
    /// The route's `backend_port` if a port override makes it select the lane
    /// of the route's first pick. Without one the value has no effect.
    lane_port: Option<u16>,
}

impl ConfiguredPool {
    /// `None` when the route has no upstream, or its upstream is not published.
    pub(crate) fn of(route: &Proxy, lb_snapshot: &LoadBalancerCacheInner) -> Option<Self> {
        let balancer = lb_snapshot.balancer(&route.namespace, route.upstream_id.as_deref()?)?;
        Some(Self {
            upstream_revision: balancer.pool_revision,
            subset: route.upstream_subset.clone(),
            lane_port: route
                .dispatch_port_overrides
                .as_ref()
                .is_some_and(|overrides| overrides.contains_key(&route.backend_port))
                .then_some(route.backend_port),
        })
    }
}

/// Whether the pool of one epoch holds the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Membership {
    Listed,
    Absent {
        /// `LoadBalancer::departure_of` the target.
        departure: Option<u64>,
    },
}

impl Membership {
    /// The pool of `route` does not hold `host:port`. The caller looked it up in
    /// `subset`, or in the whole upstream.
    pub(crate) fn absent(
        route: &Proxy,
        lb_snapshot: &LoadBalancerCacheInner,
        subset: Option<&str>,
        host: &str,
        port: u16,
    ) -> Self {
        let departure = route
            .upstream_id
            .as_deref()
            .and_then(|upstream_id| lb_snapshot.balancer(&route.namespace, upstream_id))
            .and_then(|balancer| balancer.departure_of(subset, host, port));
        Self::Absent { departure }
    }
}

/// Follows one target through the published request epochs.
///
/// While nothing was published, [`Self::advance`] compares two integers and
/// [`Self::absent_too_long`] one instant.
#[derive(Debug)]
pub(crate) struct TargetPresence {
    /// Generations of the epoch that was checked last.
    config_generation: u64,
    lb_generation: u64,
    /// The configured part of the pool in that epoch.
    pool: Option<ConfiguredPool>,
    /// When service discovery was first seen to leave the target out of the
    /// pool. `None` while the target is in it.
    absent_since: Option<Instant>,
    /// The departure that began the absence, as far as it is known.
    departure: Option<u64>,
}

/// A newer epoch that the caller has to look the target up in.
#[must_use]
pub(crate) struct NewEpoch {
    /// Configuration was published, not only a discovery result.
    reloaded: bool,
}

impl TargetPresence {
    /// Start from the epoch the session was admitted under.
    pub(crate) fn admitted(epoch: &RequestEpoch, route: &Proxy) -> Self {
        Self {
            config_generation: epoch.config_generation,
            lb_generation: epoch.lb_generation,
            pool: ConfiguredPool::of(route, &epoch.load_balancer),
            absent_since: None,
            departure: None,
        }
    }

    /// Move on to `current`. `None` when it says nothing new: it is the epoch
    /// that was checked last, or an older one that a periodic pass still holds
    /// while a session it reaches was admitted under a newer one.
    pub(crate) fn advance(&mut self, current: &RequestEpoch) -> Option<NewEpoch> {
        let reloaded = current.config_generation > self.config_generation;
        let republished = current.lb_generation > self.lb_generation;
        let older = current.config_generation < self.config_generation
            || current.lb_generation < self.lb_generation;
        if older || !(reloaded || republished) {
            return None;
        }
        self.config_generation = current.config_generation;
        self.lb_generation = current.lb_generation;
        Some(NewEpoch { reloaded })
    }

    /// Record the target's `membership` in the route's `pool` of the new epoch.
    /// Returns `true` when it is absent after a reload changed the pool, which
    /// ends the session at once.
    pub(crate) fn record(
        &mut self,
        epoch: NewEpoch,
        pool: Option<ConfiguredPool>,
        membership: Membership,
        now: Instant,
    ) -> bool {
        let reconfigured = epoch.reloaded && (pool.is_none() || pool != self.pool);
        self.pool = pool;
        let Membership::Absent { departure } = membership else {
            self.absent_since = None;
            return false;
        };
        if reconfigured {
            return true;
        }
        if departure.is_some() && departure != self.departure {
            // It came back and left again since the last check.
            self.departure = departure;
            self.absent_since = None;
        }
        self.absent_since.get_or_insert(now);
        false
    }

    /// Whether service discovery left the target out for the whole
    /// [`DISCOVERY_WITHDRAWAL_GRACE`].
    pub(crate) fn absent_too_long(&self, now: Instant) -> bool {
        self.absent_since
            .is_some_and(|since| now.saturating_duration_since(since) >= DISCOVERY_WITHDRAWAL_GRACE)
    }
}

/// Why a UDP or DTLS proxy session ended with its target. Low-cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTargetEnd {
    /// A reload deleted the route, or removed the target from it.
    RouteWithdrawn,
    /// Service discovery left the target out of the route's pool for
    /// [`DISCOVERY_WITHDRAWAL_GRACE`].
    TargetWithdrawn,
    /// A reload changed the route's `dns_override`, so the address the session's
    /// socket is connected to is no longer the one the route maps the target to.
    RouteTargetPinChanged,
    /// The target now requires a transport that the session's plain UDP socket
    /// cannot provide, so a new session on it would be refused.
    TargetTransportChanged,
}

impl SessionTargetEnd {
    /// Stable reason token, the same as CONNECT-UDP reports for the same event.
    /// Never carries target material.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RouteWithdrawn => "route_withdrawn",
            Self::TargetWithdrawn => "target_withdrawn",
            Self::RouteTargetPinChanged => "route_target_pin_changed",
            Self::TargetTransportChanged => "target_transport_changed",
        }
    }
}

/// A target, and the route it was selected on.
#[derive(Debug, PartialEq, Eq, Hash)]
struct RouteTarget {
    namespace: String,
    proxy_id: String,
    host: String,
    port: u16,
}

/// Follows the target of one UDP or DTLS proxy session.
///
/// The pool of such a session is every target of its route's upstream, or the
/// configured backend when the route has none: a UDP or DTLS proxy cannot name
/// an upstream subset, and its per-port load-balancer lane is used only when it
/// contains every target.
#[derive(Debug)]
pub struct SessionTarget {
    target: Arc<RouteTarget>,
    dns_override: Option<String>,
    presence: TargetPresence,
}

impl SessionTarget {
    /// Start from the epoch the session was admitted under. `route` is that
    /// epoch's proxy, and `host:port` the target selected on it.
    pub fn new(admitted: &RequestEpoch, route: &Proxy, host: &str, port: u16) -> Self {
        Self {
            target: Arc::new(RouteTarget {
                namespace: route.namespace.clone(),
                proxy_id: route.id.clone(),
                host: host.to_owned(),
                port,
            }),
            dns_override: route.dns_override.clone(),
            presence: TargetPresence::admitted(admitted, route),
        }
    }

    /// Why the session must end now, if it must.
    pub fn check(
        &mut self,
        lookups: &mut TargetLookups<'_>,
        now: Instant,
    ) -> Option<SessionTargetEnd> {
        if let Some(epoch) = self.presence.advance(lookups.current) {
            let Some(standing) = lookups.standing(&self.target) else {
                return Some(SessionTargetEnd::RouteWithdrawn);
            };
            if standing.dns_override != self.dns_override.as_deref() {
                return Some(SessionTargetEnd::RouteTargetPinChanged);
            }
            let membership = match standing.listing {
                Listing::Dialable => Membership::Listed,
                Listing::Absent => standing.absence,
                Listing::TransportRequired => {
                    return Some(SessionTargetEnd::TargetTransportChanged);
                }
            };
            let pool = standing.pool.clone();
            if self.presence.record(epoch, pool, membership, now) {
                return Some(SessionTargetEnd::RouteWithdrawn);
            }
        }
        self.presence
            .absent_too_long(now)
            .then_some(SessionTargetEnd::TargetWithdrawn)
    }
}

/// How the pool of a route lists a target.
#[derive(Clone, Copy)]
enum Listing {
    Absent,
    Dialable,
    /// Every entry with the target's host and port requires a transport that a
    /// plain UDP socket cannot provide.
    TransportRequired,
}

impl Listing {
    fn of(balancer: &LoadBalancer, host: &str, port: u16) -> Self {
        let mut listing = Self::Absent;
        for (_, target) in balancer.targets_named(host, port) {
            if direct_socket_transport_refusal(target).is_none() {
                return Self::Dialable;
            }
            listing = Self::TransportRequired;
        }
        listing
    }
}

/// Where a target stands in one published epoch.
struct Standing<'e> {
    dns_override: Option<&'e str>,
    pool: Option<ConfiguredPool>,
    listing: Listing,
    /// What to record when the listing is [`Listing::Absent`].
    absence: Membership,
}

impl<'e> Standing<'e> {
    /// `None` when the route is gone.
    fn of(current: &'e RequestEpoch, target: &RouteTarget) -> Option<Self> {
        let route = current.proxy_by_namespaced_id(&target.namespace, &target.proxy_id)?;
        let balancers = &current.load_balancer;
        let listing = match route.upstream_id.as_deref() {
            Some(upstream_id) => balancers
                .balancer(&route.namespace, upstream_id)
                .map_or(Listing::Absent, |balancer| {
                    Listing::of(balancer, &target.host, target.port)
                }),
            None if route.backend_port == target.port
                && route.backend_host.eq_ignore_ascii_case(&target.host) =>
            {
                Listing::Dialable
            }
            None => Listing::Absent,
        };
        Some(Self {
            dns_override: route.dns_override.as_deref(),
            pool: ConfiguredPool::of(route, balancers),
            listing,
            absence: Membership::absent(route, balancers, None, &target.host, target.port),
        })
    }
}

/// The target lookups of one periodic pass over a listener's sessions.
///
/// Many sessions share a target, so each target is looked up once per pass.
pub struct TargetLookups<'e> {
    current: &'e RequestEpoch,
    found: HashMap<Arc<RouteTarget>, Option<Standing<'e>>>,
}

impl<'e> TargetLookups<'e> {
    /// Allocates nothing until a session has to be checked against `current`.
    pub fn new(current: &'e RequestEpoch) -> Self {
        Self {
            current,
            found: HashMap::new(),
        }
    }

    /// How many targets this pass looked up.
    pub fn looked_up(&self) -> usize {
        self.found.len()
    }

    fn standing(&mut self, target: &Arc<RouteTarget>) -> Option<&Standing<'e>> {
        let current = self.current;
        self.found
            .entry(Arc::clone(target))
            .or_insert_with(|| Standing::of(current, target))
            .as_ref()
    }
}
