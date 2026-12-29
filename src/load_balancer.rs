//! Load balancer for distributing requests across upstream targets.
//!
//! Supports multiple algorithms: round-robin, weighted round-robin,
//! least connections, least latency, consistent hashing, and random.

use crate::config::types::{
    FAILOVER_PRIORITY_LABEL_CLUSTER, FAILOVER_PRIORITY_LABEL_HOSTNAME,
    FAILOVER_PRIORITY_LABEL_NETWORK, FAILOVER_PRIORITY_LABEL_REGION,
    FAILOVER_PRIORITY_LABEL_SUBZONE, FAILOVER_PRIORITY_LABEL_ZONE, GatewayConfig,
    HealthCheckConfig, LoadBalancerAlgorithm, LocalityPreference, Proxy, SubsetDefinition,
    Upstream, UpstreamLocalityLbSetting, UpstreamPortOverride, UpstreamTarget,
    parse_failover_priority_entry,
};
use crate::health_check::{ActiveUnhealthyTargets, ProxyHealthState};
use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use crate::fips::backend::rand::{SecureRandom, SystemRandom};

/// Fibonacci / golden-ratio hash for fast pseudo-random distribution of sequential counters.
/// Maps sequential u64 inputs to well-distributed outputs across the full u64 range.
/// Used by the Random load balancer algorithm instead of SipHash (DefaultHasher) for
/// ~10x faster selection (~1-2ns vs ~15-25ns per call).
///
/// Same technique used in `overload.rs` for RED shedding and in the Linux kernel's
/// hash_long() for hash table slot selection.
#[inline]
fn golden_ratio_hash(val: u64) -> u64 {
    val.wrapping_mul(0x9E3779B97F4A7C15)
}

/// Fast non-cryptographic hash for consistent hashing key distribution.
/// FxHash-style multiply-rotate — ~3-5ns vs SipHash's ~15-25ns per call.
/// Security against HashDoS is irrelevant here: the input is client IP or a
/// config-selected cookie/header value, and collision resistance only affects
/// load distribution balance, not memory safety.
#[inline]
fn fx_hash_str(s: &str) -> u64 {
    let mut hash: u64 = 0;
    for &byte in s.as_bytes() {
        hash = hash.rotate_left(5) ^ (byte as u64);
        hash = hash.wrapping_mul(0x517cc1b727220a95);
    }
    hash
}

/// Virtual nodes the lowest positive-weight target on a consistent-hash ring
/// receives (and every target receives when all weights on the ring are
/// equal, which keeps equal-weight rings identical to the historical
/// fixed-150 ring).
const CONSISTENT_HASH_BASE_VNODES: u64 = 150;

/// Ring-size budget for weighted consistent-hash rings, in virtual nodes
/// (each point is a 16-byte `(u64, usize)` pair plus a 4-byte skip-table
/// entry, so 16,384 points is 320 KiB). SRV-tiered upstreams apply the budget
/// per priority tier (at most `MAX_SRV_PRIORITY_TIERS` tiers plus the
/// unprioritized group).
///
/// The effective budget for one ring is
/// `max(CONSISTENT_HASH_MAX_RING_VNODES, CONSISTENT_HASH_BASE_VNODES * positive_targets)`,
/// so an equal-weight ring is never shrunk below the historical
/// 150-per-target size. Only rings whose proportional size would exceed the
/// budget (extreme weight ratios such as 65535:1) are scaled down.
const CONSISTENT_HASH_MAX_RING_VNODES: u64 = 16_384;

/// Number of virtual nodes each `(target_index, weight)` entry gets on a
/// consistent-hash ring (issue #8058).
///
/// - Positive weights are proportional: the lowest positive weight `w_min`
///   anchors [`CONSISTENT_HASH_BASE_VNODES`] and a target of weight `w` gets
///   `round(150 * w / w_min)`. Equal weights therefore produce exactly 150
///   each. Anchoring on the smallest weight (rather than the gcd) keeps a
///   non-divisible split such as Gateway API's rescaled `65535:7281` at
///   `1350:150` instead of exploding the ring.
/// - Weight `0` gets no virtual nodes: the target receives no new keys while
///   any positive-weight candidate is eligible. Cookie bindings that already
///   name the target are resolved by the sticky binding index, not the ring.
/// - All-zero weights (no positive entry) fall back to equal shares, the same
///   way weighted round-robin treats an all-zero set, so the ring is never
///   empty for a non-empty target set.
/// - When the proportional total would exceed the ring budget, every
///   positive-weight target gets one virtual node and the rest of the budget
///   is apportioned as `w * (budget - positive_targets) / total_weight`, so
///   the ring never exceeds the budget, every positive-weight target stays
///   reachable, and extreme ratios are approximated rather than exact. The
///   lightest targets then hold few points, so the split *among them* (for
///   example while the heavy target is unhealthy) is coarse.
///
/// Virtual node `k` of a target is always the same ring point, so a change in
/// a target's count only adds or removes its tail points; keys owned by points
/// that survive do not move.
fn consistent_hash_vnode_counts(weights: &[(usize, u32)]) -> Vec<(usize, u64)> {
    let positive_count = weights.iter().filter(|(_, weight)| *weight > 0).count() as u64;
    let Some(min_weight) = weights
        .iter()
        .filter(|(_, weight)| *weight > 0)
        .map(|(_, weight)| u128::from(*weight))
        .min()
    else {
        return weights
            .iter()
            .map(|&(idx, _)| (idx, CONSISTENT_HASH_BASE_VNODES))
            .collect();
    };
    let base = u128::from(CONSISTENT_HASH_BASE_VNODES);
    // round(base * w / min) without floating point; w <= u32::MAX so u128
    // cannot overflow.
    let proportional = |weight: u32| -> u128 {
        let numerator = base * u128::from(weight) * 2 + min_weight;
        numerator / (min_weight * 2)
    };
    let desired_total: u128 = weights
        .iter()
        .filter(|(_, weight)| *weight > 0)
        .map(|&(_, weight)| proportional(weight))
        .sum();
    let budget = u128::from(
        CONSISTENT_HASH_MAX_RING_VNODES
            .max(CONSISTENT_HASH_BASE_VNODES.saturating_mul(positive_count)),
    );
    if desired_total <= budget {
        return weights
            .iter()
            .map(|&(idx, weight)| {
                let count = if weight == 0 {
                    0
                } else {
                    proportional(weight) as u64
                };
                (idx, count)
            })
            .collect();
    }
    let total_weight: u128 = weights.iter().map(|&(_, weight)| u128::from(weight)).sum();
    // budget >= 150 * positive_count, so reserving one point per positive
    // target leaves a non-negative remainder; the floored shares of that
    // remainder sum to at most the remainder, keeping the total <= budget.
    let remainder = budget - u128::from(positive_count);
    weights
        .iter()
        .map(|&(idx, weight)| {
            let count = if weight == 0 {
                0
            } else {
                // total_weight >= weight > 0, so the quotient is <= remainder.
                (1 + (u128::from(weight) * remainder) / total_weight) as u64
            };
            (idx, count)
        })
        .collect()
}

/// Most ring positions one consistent-hash selection visits (skip-table hops
/// included) before it stops walking and falls back to weighted rendezvous
/// (highest-random-weight) hashing over the eligible candidates. A key whose
/// own point's target is eligible resolves in one step; only keys of
/// ineligible targets walk, and this bound keeps a large ring whose eligible
/// targets hold a small share from costing O(ring) per request while keeping
/// minimal remapping across eligible-set changes (issue #8058).
const CONSISTENT_HASH_MAX_WALK_STEPS: usize = 128;

/// SplitMix64 avalanche finalizer used to turn `(key_hash, target_seed)` into
/// an independent, uniform 64-bit hash for the weighted rendezvous (HRW)
/// fallback.
#[inline]
fn splitmix64_mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

/// Mix a request key hash with a precomputed target seed into a uniform 64-bit
/// HRW hash. Bijective in `key_hash` and `target_seed` independently so
/// distinct targets always hash distinctly for a given key.
#[inline]
fn hrw_pair_hash(key_hash: u64, target_seed: u64) -> u64 {
    splitmix64_mix((key_hash ^ target_seed).wrapping_add(0x9e37_79b9_7f4a_7c15))
}

/// Precompute one stable HRW identity seed per target, index-aligned with
/// `host_port_keys`. Uses the same `"{host:port}"` / `"{host:port}#{n}"`
/// disambiguation as [`build_hash_ring_for_indices`], so seeds do not depend
/// on target indices shifting across rebuilds and duplicate `host:port`
/// entries stay distinct.
fn build_consistent_hash_target_seeds(host_port_keys: &[String]) -> Vec<u64> {
    use std::fmt::Write as _;

    let mut seeds = Vec::with_capacity(host_port_keys.len());
    let mut occurrences: HashMap<&str, u32> = HashMap::with_capacity(host_port_keys.len());
    let mut disambiguated = String::new();
    for key in host_port_keys {
        let occurrence = occurrences.entry(key.as_str()).or_insert(0);
        let duplicate = *occurrence;
        *occurrence = occurrence.saturating_add(1);
        let raw = if duplicate == 0 {
            fx_hash_str(key)
        } else {
            disambiguated.clear();
            let _ = write!(disambiguated, "{key}#{duplicate}");
            fx_hash_str(&disambiguated)
        };
        seeds.push(splitmix64_mix(raw));
    }
    seeds
}

/// Weighted rendezvous (HRW) score for one positive-weight candidate:
/// `weight / -ln(1 - x)` where `x` is the candidate's uniform `(key_hash,
/// target_seed)` hash mapped onto 52-bit midpoints in `(0, 1)`. Maximizing
/// this score is equivalent to minimizing `-ln(u) / weight`, which selects
/// each eligible candidate with probability `weight / sum(weights)` and
/// preserves minimal remapping when eligible targets are added or removed.
///
/// Using 52-bit midpoints `(k + 0.5) * 2^-52` guarantees `x` is exact in
/// `f64` and strictly inside `[2^-53, 1 - 2^-53]`, so `-(-x).ln_1p()` is
/// always strictly positive and finite (never `0.0`, `Inf`, or `NaN`).
#[inline]
fn weighted_hrw_score(key_hash: u64, target_seed: u64, weight: u32) -> f64 {
    // 2^-52, exact in IEEE 754 f64.
    const INV_TWO_POW_52: f64 = 1.0 / 4_503_599_627_370_496.0;
    let pair_hash = hrw_pair_hash(key_hash, target_seed);
    let x = ((pair_hash >> 12) as f64 + 0.5) * INV_TWO_POW_52;
    let neg_ln = -(-x).ln_1p();
    f64::from(weight) / neg_ln
}

/// Allocation-free weighted rendezvous (HRW) selector over eligible targets.
///
/// Positive-weight targets compete by [`weighted_hrw_score`]. Weight-0
/// targets are ignored whenever any positive-weight target is eligible; when
/// every eligible target has weight 0, they compete by unweighted HRW
/// ([`hrw_pair_hash`]). Ties break by `target_seed` so selection never
/// depends on candidate iteration order or target indices.
struct WeightedHrwPicker {
    key_hash: u64,
    best_pos: Option<(usize, f64, u64)>,
    best_zero: Option<(usize, u64, u64)>,
}

impl WeightedHrwPicker {
    #[inline]
    fn new(key_hash: u64) -> Self {
        Self {
            key_hash,
            best_pos: None,
            best_zero: None,
        }
    }

    #[inline]
    fn consider(&mut self, slot: usize, target_seed: u64, weight: u32) {
        if weight > 0 {
            let score = weighted_hrw_score(self.key_hash, target_seed, weight);
            let better = match self.best_pos {
                None => true,
                Some((_, best_score, best_seed)) => score
                    .total_cmp(&best_score)
                    .then_with(|| target_seed.cmp(&best_seed))
                    .is_gt(),
            };
            if better {
                self.best_pos = Some((slot, score, target_seed));
            }
        } else if self.best_pos.is_none() {
            let score = hrw_pair_hash(self.key_hash, target_seed);
            let better = match self.best_zero {
                None => true,
                Some((_, best_score, best_seed)) => (score, target_seed) > (best_score, best_seed),
            };
            if better {
                self.best_zero = Some((slot, score, target_seed));
            }
        }
    }

    #[inline]
    fn finish(self) -> Option<usize> {
        self.best_pos
            .map(|(slot, _, _)| slot)
            .or_else(|| self.best_zero.map(|(slot, _, _)| slot))
    }
}

/// Precomputed consistent-hash ring: sorted `(point hash, target index)`
/// pairs plus a skip table for the ring walk. Built at balancer construction
/// (config reload), never per request.
#[derive(Debug, Default)]
struct HashRing {
    points: Vec<(u64, usize)>,
    /// For each point, the position of the next point (cyclically) owned by a
    /// different target, or the point's own position when every point belongs
    /// to one target. Lets the walk skip a whole run of an ineligible target's
    /// points in one step, so a capped ring whose heavy target is unhealthy
    /// is not scanned point by point (issue #8058). Empty only for an empty
    /// ring or one too large for `u32` positions; the walk then steps by one.
    next_other: Vec<u32>,
}

impl std::ops::Deref for HashRing {
    type Target = [(u64, usize)];

    fn deref(&self) -> &Self::Target {
        &self.points
    }
}

impl HashRing {
    fn new(points: Vec<(u64, usize)>) -> Self {
        let next_other = Self::build_next_other(&points);
        Self { points, next_other }
    }

    fn build_next_other(points: &[(u64, usize)]) -> Vec<u32> {
        let len = points.len();
        if len == 0 || u32::try_from(len).is_err() {
            return Vec::new();
        }
        let Some(boundary) = (0..len).find(|&i| points[i].1 != points[(i + 1) % len].1) else {
            // Every point belongs to one target.
            return (0..len).map(|i| i as u32).collect();
        };
        // Fill backwards from a position whose successor is a different
        // target, so each position's successor is always resolved first.
        let mut next_other = vec![0u32; len];
        let mut i = boundary;
        for _ in 0..len {
            let succ = (i + 1) % len;
            next_other[i] = if points[succ].1 != points[i].1 {
                succ as u32
            } else {
                next_other[succ]
            };
            i = (i + len - 1) % len;
        }
        next_other
    }

    /// Next walk position after `pos` that could hold a different target.
    #[inline]
    fn next_candidate_position(&self, pos: usize) -> usize {
        match self.next_other.get(pos) {
            Some(&next) => next as usize,
            None => (pos + 1) % self.points.len(),
        }
    }

    /// Walk the ring clockwise from the point for `hash` and return the first
    /// target index accepted by `eligible`. Equivalent to visiting every
    /// position in order, but skips runs of one rejected target via
    /// `next_other`. Returns `None` when no point's target is accepted, or
    /// after [`CONSISTENT_HASH_MAX_WALK_STEPS`] rejected positions; callers
    /// then fall back to weighted rendezvous (HRW) hashing over the eligible
    /// candidates.
    #[inline]
    fn first_eligible(&self, hash: u64, mut eligible: impl FnMut(usize) -> bool) -> Option<usize> {
        let len = self.points.len();
        if len == 0 {
            return None;
        }
        let mut pos = match self.points.binary_search_by_key(&hash, |&(h, _)| h) {
            Ok(p) => p,
            Err(p) => p % len,
        };
        let mut travelled = 0usize;
        let mut steps = 0usize;
        while travelled < len && steps < CONSISTENT_HASH_MAX_WALK_STEPS {
            steps += 1;
            let target_idx = self.points[pos].1;
            if eligible(target_idx) {
                return Some(target_idx);
            }
            let next = self.next_candidate_position(pos);
            if next == pos {
                // Single-target ring and that target was rejected.
                return None;
            }
            travelled += (next + len - pos) % len;
            pos = next;
        }
        None
    }
}

/// Build a weighted consistent-hash ring over `indices` (sorted ring point ->
/// target index). Virtual node counts come from
/// [`consistent_hash_vnode_counts`] over the weights of exactly these
/// indices, so subset and per-port rings are weighted within their own
/// target set. When the upstream has RFC 2782 SRV priority tiers
/// (`srv_priorities` non-empty), counts are computed per tier, each together
/// with the unprioritized targets that stay eligible beside it: SRV weights
/// are only comparable within a priority, and the balancer only ever serves
/// one tier at a time, so an ineligible tier's weights must not shrink the
/// serving tier's points.
/// Built at config reload / balancer construction, never per request.
fn build_hash_ring_for_indices<I>(
    host_port_keys: &[String],
    targets: &[UpstreamTarget],
    srv_priorities: &[u32],
    indices: I,
) -> HashRing
where
    I: IntoIterator<Item = usize>,
{
    use std::fmt::Write as _;

    let weighted: Vec<(usize, u32)> = indices
        .into_iter()
        .filter(|&idx| idx < host_port_keys.len())
        .filter_map(|idx| targets.get(idx).map(|target| (idx, target.weight)))
        .collect();
    let tier_of = |idx: usize| {
        srv_priorities
            .get(idx)
            .copied()
            .unwrap_or(SRV_PRIORITY_NONE)
    };
    let mut tiers: Vec<u32> = weighted
        .iter()
        .map(|&(idx, _)| tier_of(idx))
        .filter(|&tier| tier != SRV_PRIORITY_NONE)
        .collect();
    tiers.sort_unstable();
    tiers.dedup();
    let counts = if tiers.is_empty() {
        consistent_hash_vnode_counts(&weighted)
    } else {
        // Unprioritized targets are eligible alongside whichever tier serves,
        // so each tier is sized together with them. The unprioritized
        // targets keep the counts from the primary (lowest-numbered) tier's
        // group, the one that serves while it has a healthy member; a lower
        // tier's ratio to them is exact whenever both groups share the same
        // lowest weight.
        let unprioritized: Vec<(usize, u32)> = weighted
            .iter()
            .copied()
            .filter(|&(idx, _)| tier_of(idx) == SRV_PRIORITY_NONE)
            .collect();
        let mut counts = Vec::with_capacity(weighted.len());
        for (rank, tier) in tiers.into_iter().enumerate() {
            let mut group: Vec<(usize, u32)> = weighted
                .iter()
                .copied()
                .filter(|&(idx, _)| tier_of(idx) == tier)
                .collect();
            group.extend_from_slice(&unprioritized);
            counts.extend(
                consistent_hash_vnode_counts(&group)
                    .into_iter()
                    .filter(|&(idx, _)| rank == 0 || tier_of(idx) != SRV_PRIORITY_NONE),
            );
        }
        // Back to target order so duplicate-endpoint numbering below is
        // stable regardless of tier grouping.
        counts.sort_by_key(|&(idx, _)| idx);
        counts
    };
    let total: u64 = counts.iter().map(|(_, count)| *count).sum();
    let mut hash_ring = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    let mut vnode_key = String::new();
    // One ring can hold several targets with the same `host:port` (Gateway
    // API backendRefs that resolve to one endpoint through different Services
    // or Service ports). Identical point keys would give them identical
    // points, and the lower index would win every tie, so the later entry
    // would never receive a key. The first occurrence keeps the historical
    // key; each later one is disambiguated by its occurrence number.
    let mut occurrences: HashMap<&str, u32> = HashMap::new();
    for (idx, count) in counts {
        let Some(key) = host_port_keys.get(idx) else {
            continue;
        };
        let occurrence = occurrences.entry(key.as_str()).or_insert(0);
        let duplicate = *occurrence;
        *occurrence = occurrence.saturating_add(1);
        for vnode in 0..count {
            // Same `"{host:port}:{vnode}"` point keys as the historical ring,
            // so equal-weight rings keep their exact placement.
            vnode_key.clear();
            let _ = if duplicate == 0 {
                write!(vnode_key, "{key}:{vnode}")
            } else {
                write!(vnode_key, "{key}#{duplicate}:{vnode}")
            };
            hash_ring.push((fx_hash_str(&vnode_key), idx));
        }
    }
    hash_ring.sort_by_key(|&(hash, _)| hash);
    HashRing::new(hash_ring)
}

/// Maximum number of upstream targets eligible for the stack-allocated bitset
/// fast path. Upstreams with more targets fall back to the Vec-based path.
/// 128 covers essentially all real-world upstream configurations.
const MAX_BITSET_TARGETS: usize = 128;

/// Stack-allocated bitset for up to 128 upstream targets.
///
/// Provides O(1) health/candidate membership checks on the selection hot path,
/// eliminating per-request `Vec` allocations and replacing repeated `DashMap`
/// lookups with single-pass construction followed by free bit tests. Health
/// state is sampled once into the bitset at the start of `select()` so
/// algorithms never touch `DashMap` during selection.
#[derive(Clone, Copy)]
struct HealthBitset {
    bits: u128,
    len: u8,
}

impl HealthBitset {
    /// All targets healthy — all bits set for `n` targets.
    #[inline]
    fn all(n: usize) -> Self {
        debug_assert!(n <= MAX_BITSET_TARGETS);
        let bits = if n >= 128 {
            u128::MAX
        } else if n == 0 {
            0
        } else {
            (1u128 << n) - 1
        };
        Self { bits, len: n as u8 }
    }

    #[inline]
    fn empty() -> Self {
        Self { bits: 0, len: 0 }
    }

    #[inline]
    fn set(&mut self, idx: usize) {
        self.bits |= 1u128 << idx;
        self.len += 1;
    }

    #[inline]
    fn clear(&mut self, idx: usize) {
        if self.bits & (1u128 << idx) != 0 {
            self.bits &= !(1u128 << idx);
            self.len -= 1;
        }
    }

    #[inline]
    fn contains(&self, idx: usize) -> bool {
        self.bits & (1u128 << idx) != 0
    }

    #[inline]
    fn count(&self) -> usize {
        self.len as usize
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn is_all(&self, total: usize) -> bool {
        self.len as usize == total
    }

    /// Return the index of the `n`th set bit (0-based among set bits).
    /// Used by round-robin/random to map a counter to a healthy target by
    /// ordinal position without allocating a filtered Vec. Cost: O(n)
    /// clear-lowest-bit operations, which for typical upstream sizes (2-20
    /// targets) is a handful of cycles on register-width integers.
    #[inline]
    fn nth_set_bit(&self, n: usize) -> usize {
        debug_assert!(!self.is_empty());
        let wrapped = n % self.len as usize;
        let mut remaining = self.bits;
        for _ in 0..wrapped {
            remaining &= remaining - 1; // clear lowest set bit
        }
        remaining.trailing_zeros() as usize
    }

    /// Build a bitset directly from a raw `u128` mask, recomputing `len` from
    /// the population count. Used to construct candidate masks (e.g. subset∩port)
    /// without a per-request `Vec` — the result stays a stack `u128`.
    #[inline]
    fn from_bits(bits: u128) -> Self {
        Self {
            bits,
            len: bits.count_ones() as u8,
        }
    }

    /// Intersection of two bitsets (`self & other`) as a new stack `u128`.
    /// Alloc-free analogue of intersecting two index slices.
    #[inline]
    fn intersect(&self, other: &Self) -> Self {
        Self::from_bits(self.bits & other.bits)
    }

    /// Invoke `f` once per set bit, in ascending index order, without
    /// allocating. Iterates by repeatedly reading and clearing the lowest set
    /// bit — O(popcount) on register-width integers.
    #[inline]
    fn for_each_set_bit(&self, mut f: impl FnMut(usize)) {
        let mut remaining = self.bits;
        while remaining != 0 {
            let idx = remaining.trailing_zeros() as usize;
            f(idx);
            remaining &= remaining - 1; // clear lowest set bit
        }
    }
}

fn bitset_for_indices(indices: &[usize]) -> HealthBitset {
    let mut bitset = HealthBitset::empty();
    for &idx in indices {
        debug_assert!(idx < MAX_BITSET_TARGETS);
        if idx < MAX_BITSET_TARGETS {
            bitset.set(idx);
        }
    }
    bitset
}

fn membership_mask_for_indices(len: usize, indices: &[usize]) -> Vec<bool> {
    let mut mask = vec![false; len];
    for &idx in indices {
        if let Some(slot) = mask.get_mut(idx) {
            *slot = true;
        }
    }
    mask
}

use crossbeam_utils::CachePadded;
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Cap on a precomputed smooth-WRR schedule length.
///
/// Normal weights produce `sum(weight)/gcd` entries (often tens). Pathological
/// huge periods are proportionally apportioned into this many entries while
/// retaining at least one entry for every positive-weight target.
const WRR_MAX_SCHEDULE_LEN: usize = 8192;

/// Maximum smooth-WRR construction work (`schedule_steps × positive_candidates`)
/// before publishing a lottery-only sentinel instead of running the quadratic
/// NGINX loop on a Tokio worker.
///
/// Ordinary sets (small candidate counts and uncapped or modest periods) stay
/// well under this budget and retain exact smooth-WRR sequences. The bound is
/// `WRR_MAX_SCHEDULE_LEN × MAX_BITSET_TARGETS` (8192 × 128): a full bitset-path
/// capped period is still buildable, while pathologically large candidate ×
/// period products fall back. Oversized builds publish an exact-key empty-order
/// schedule (`!zero_weight`) so the same fingerprint does not repeatedly retry
/// the expensive construction; steady hits then use the allocation-free
/// weighted-lottery / all-zero round-robin path.
const WRR_SMOOTH_BUILD_MAX_WORK: u64 = (WRR_MAX_SCHEDULE_LEN as u64) * (MAX_BITSET_TARGETS as u64);

/// Bound on concurrently cached healthy-set schedules per WRR lane.
///
/// One [`LoadBalancer`] is shared for an upstream, but per-proxy passive health,
/// retry exclusions, and locality candidate sets produce distinct fingerprints.
/// Caching several recurring fingerprints avoids thrashing a single slot (and
/// the rebuild path) under realistic shared-upstream traffic.
const WRR_SCHEDULE_CACHE_SLOTS: usize = 8;

/// After the fingerprint cache is full, attempt a schedule publish at most once
/// per this many locked miss decisions.
///
/// Cold-start fills of empty slots are uncapped. Sustained churn beyond
/// [`WRR_SCHEDULE_CACHE_SLOTS`] therefore cannot rebuild/allocate a smooth
/// schedule on every request; unsampled misses use the allocation-free
/// candidate scan instead.
const WRR_MISS_PUBLISH_SAMPLE: u64 = 64;

/// Per-schedule selection-counter shards (power of two).
///
/// Small healthy sets make a single shared `AtomicU64` the throughput ceiling:
/// concurrent workers bounce one cache line on every pick and can fall *below*
/// single-thread throughput. Sharded, cache-line-padded counters keep each
/// worker on its own line while every shard still walks the same precomputed
/// smooth-WRR order (the schedule-defined long-run ratios are preserved;
/// workers no longer share one global interleaving).
const WRR_COUNTER_SHARDS: usize = 16;

/// Exact cache key for one healthy target set.
#[derive(Debug)]
enum WrrScheduleKey {
    Invalid,
    Bitset(u128),
    Indices(Box<[usize]>),
}

/// Precomputed smooth weighted round-robin order for one healthy fingerprint.
///
/// Built on the cold path when a fingerprint miss is allowed to publish into
/// the lane cache (empty-slot fill or rate-sampled replacement); steady-state
/// selection only loads a matching slot via [`ArcSwap`] and advances one
/// sharded [`AtomicU64`]. Unsampled / contended misses never construct this
/// value — they use the allocation-free candidate scan instead.
///
/// # Order / flag contract
///
/// - Non-empty `order`, `zero_weight == false`: exact or weight-bounded smooth
///   WRR walk.
/// - Empty `order`, `zero_weight == true`: all-zero weights — round-robin over
///   the current healthy set via shard counters.
/// - Empty `order`, `zero_weight == false`, non-[`Invalid`] key: **lottery-only
///   sentinel** published when smooth construction would exceed
///   [`WRR_SMOOTH_BUILD_MAX_WORK`]. Hits use the allocation-free weighted
///   lottery (or all-zero RR if weights are later all zero) and never retry the
///   quadratic build for this exact key.
struct WrrSchedule {
    /// Exact healthy-set identity. The >128-target path retains its indices so
    /// a hash collision can never reuse a schedule for the wrong candidate set.
    key: WrrScheduleKey,
    /// Per-worker counter shards. Each cached healthy set keeps its own shard
    /// set so alternating fingerprints cannot alias onto one counter parity.
    counters: [CachePadded<AtomicU64>; WRR_COUNTER_SHARDS],
    /// Target indices in NGINX smooth-WRR order for one exact or proportionally
    /// bounded weight period. Empty for inactive/invalid, all-zero, or
    /// lottery-only sentinel schedules (see struct docs).
    order: Box<[usize]>,
    /// When true, selection uses this schedule's counter over healthy targets
    /// (all-zero weight round-robin). When false with an empty `order` and a
    /// real key, the schedule is a lottery-only sentinel.
    zero_weight: bool,
}

impl WrrSchedule {
    fn invalid() -> Self {
        Self {
            key: WrrScheduleKey::Invalid,
            counters: std::array::from_fn(|_| CachePadded::new(AtomicU64::new(0))),
            order: Box::new([]),
            zero_weight: false,
        }
    }

    /// `healthy_count` is used only for all-zero schedules (`zero_weight`): it
    /// spreads shard phases across the healthy candidate count so independent
    /// shards do not start lockstep on the same RR offset. Pass `0` when
    /// unused (smooth or lottery-only).
    fn with_seed(
        key: WrrScheduleKey,
        order: Box<[usize]>,
        zero_weight: bool,
        seed: u64,
        healthy_count: usize,
    ) -> Self {
        // Deterministic stride across the healthy set: shard_i starts at
        // seed + i × max(1, healthy_count / WRR_COUNTER_SHARDS).
        let zero_phase_stride = (healthy_count / WRR_COUNTER_SHARDS).max(1) as u64;
        Self {
            key,
            // Distinct per-shard phases avoid lockstep bursts when many workers
            // start together; ratios are unchanged because each shard is itself
            // a full smooth-WRR walk of `order` (or RR/lottery over the set).
            counters: std::array::from_fn(|i| {
                let initial = if zero_weight {
                    seed.wrapping_add((i as u64).wrapping_mul(zero_phase_stride))
                } else {
                    seed.wrapping_add((i as u64).wrapping_mul(0x9E3779B97F4A7C15))
                };
                CachePadded::new(AtomicU64::new(initial))
            }),
            order,
            zero_weight,
        }
    }

    /// True when this cached schedule is a work-budget lottery-only sentinel.
    #[inline]
    fn is_lottery_only(&self) -> bool {
        self.order.is_empty() && !self.zero_weight && !matches!(self.key, WrrScheduleKey::Invalid)
    }
}

/// A new value for `LoadBalancer::pool_revision`. Cold path: at most once for
/// each balancer that configuration builds.
fn next_pool_revision() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// How long a balancer remembers that a target left. A session looks for its
/// target every few seconds, so it sees the departure long before this.
const DEPARTURE_RETENTION: Duration = Duration::from_secs(300);

/// A target's place in the whole upstream (`None`) or in one of its subsets.
type PoolMember = (Option<String>, String, u16);

/// The targets that left an upstream or one of its subsets a short time ago, each
/// with a number that no other departure has.
///
/// A long-lived session looks at the published balancer from time to time.
/// Between two looks its target can come back and leave again, and only the
/// number tells the new absence from the old one. A target whose tags change
/// moves between subsets and keeps its address.
#[derive(Default)]
struct Departures(HashMap<PoolMember, (u64, Instant)>);

impl Departures {
    /// The departures known once `current` replaces `previous`.
    fn after(previous: Option<&LoadBalancer>, current: &LoadBalancer) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);

        let Some(previous) = previous else {
            return Self::default();
        };
        let unchanged = previous.targets.len() == current.targets.len()
            && previous
                .targets
                .iter()
                .zip(&current.targets)
                .all(|(old, new)| old.port == new.port && old.host == new.host)
            && previous.subset_indices == current.subset_indices;
        if unchanged && previous.departures.0.is_empty() {
            return Self::default();
        }
        let listed: HashSet<PoolMember> = current.pool_members().collect();
        let now = Instant::now();
        let mut departures: HashMap<_, _> = previous
            .departures
            .0
            .iter()
            .filter(|(member, (_, left))| {
                !listed.contains(*member)
                    && now.saturating_duration_since(*left) < DEPARTURE_RETENTION
            })
            .map(|(member, departure)| (member.clone(), *departure))
            .collect();
        for member in previous.pool_members() {
            if !listed.contains(&member) {
                departures
                    .entry(member)
                    .or_insert_with(|| (NEXT.fetch_add(1, Ordering::Relaxed), now));
            }
        }
        Self(departures)
    }
}

/// Whether two values of one upstream define its candidate pools alike: the
/// same targets, discovery source, subsets, and port lanes.
fn defines_same_pools(installed: &Upstream, replacement: &Upstream) -> bool {
    installed.targets == replacement.targets
        && installed.service_discovery == replacement.service_discovery
        && installed.subsets == replacement.subsets
        && installed.port_overrides == replacement.port_overrides
}

/// Assign a stable counter shard for the current OS thread.
#[inline]
fn wrr_counter_shard() -> usize {
    thread_local! {
        static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    SHARD.with(|cell| {
        let current = cell.get();
        if current < WRR_COUNTER_SHARDS {
            return current;
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let assigned = (NEXT.fetch_add(1, Ordering::Relaxed) as usize) & (WRR_COUNTER_SHARDS - 1);
        cell.set(assigned);
        assigned
    })
}

/// RoundRobin / Random / LeastLatency warm-up / locality-distribute selection
/// counters. Reuses [`WRR_COUNTER_SHARDS`] and [`wrr_counter_shard`] so every
/// hot-path ticket advance stays on a per-worker [`CachePadded`] line instead of
/// bouncing a single shared `AtomicU64` that sat adjacent to read-per-selection
/// neighbors (`algorithm`, `target_indices`, `distribute_groups`, …).
type SelectionCounterShards = [CachePadded<AtomicU64>; WRR_COUNTER_SHARDS];
type CandidatePoolIndices<'a> = (Option<&'a [usize]>, Option<&'a [usize]>);

/// Healthy members of one candidate pool, as target indices.
enum HealthyPool<'a> {
    /// Upstreams of at most [`MAX_BITSET_TARGETS`] targets.
    Bitset(HealthBitset),
    /// Larger upstreams the bitset cannot represent.
    Indices(Vec<(usize, &'a Arc<UpstreamTarget>)>),
}

impl HealthyPool<'_> {
    #[inline]
    fn contains(&self, idx: usize) -> bool {
        match self {
            Self::Bitset(healthy) => healthy.contains(idx),
            Self::Indices(healthy) => healthy.iter().any(|(i, _)| *i == idx),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        match self {
            Self::Bitset(healthy) => healthy.is_empty(),
            Self::Indices(healthy) => healthy.is_empty(),
        }
    }
}

/// Where a client-named `host:port` stands in a route's candidate pool. See
/// [`LoadBalancer::resolve_named_target`].
pub(crate) enum NamedTarget {
    /// No member of the pool has this endpoint.
    NotInPool,
    /// A member has this endpoint, but none is currently eligible: it is
    /// unhealthy, or in a standby RFC 2782 SRV priority tier.
    NotEligible,
    /// The first eligible member with this endpoint.
    Eligible(Arc<UpstreamTarget>),
}

/// Odd multiplicative stride (golden-ratio fraction of 2^64) giving each
/// selection-counter shard a distinct starting phase at construction.
///
/// Matches the non-zero WRR schedule seed stride in [`WrrSchedule::with_seed`]:
/// an all-zero init would remove cache-line contention but leave every shard
/// lockstep on the same first-wave target / random sequence / distribute bucket.
/// The constant is odd (invertible mod 2^64); under wrapping multiplication the
/// per-shard phases do not collapse onto one residue for the small target counts
/// and weighted bucket totals exercised on these paths (e.g. mod 2 they alternate).
const SELECTION_COUNTER_PHASE_STRIDE: u64 = 0x9E3779B97F4A7C15;

/// Fresh selection-counter shards for a parent, port, or locality-distribute lane.
///
/// Each shard starts at `i × SELECTION_COUNTER_PHASE_STRIDE` so concurrent
/// workers that begin a wave together do not all pick the same RR offset,
/// Random hash seed, or locality-distribute bucket. Contention avoidance still
/// comes from per-shard [`CachePadded`] ownership; long-run ratios stay even
/// because each shard is itself a full RR / random / weighted-bucket walk.
/// Within one shard the ticket stream remains deterministic.
#[inline]
fn new_selection_counters() -> SelectionCounterShards {
    std::array::from_fn(|i| {
        CachePadded::new(AtomicU64::new(
            (i as u64).wrapping_mul(SELECTION_COUNTER_PHASE_STRIDE),
        ))
    })
}

/// Advance the calling thread's selection-counter shard and return the ticket.
#[inline]
fn selection_counter_ticket(counters: &SelectionCounterShards) -> u64 {
    counters[wrr_counter_shard()].fetch_add(1, Ordering::Relaxed)
}

/// Per-lane smooth-WRR state shared by parent, subset, and port selectors.
///
/// # Concurrency / distribution tradeoff
///
/// Steady-state selection is **wait-free**: each request scans the bounded
/// [`ArcSwap`] schedule slots for the current healthy fingerprint, then does
/// one sharded per-schedule [`AtomicU64::fetch_add`] to pick the next index.
/// Concurrent Tokio workers therefore scale across cores without taking a
/// blocking mutex on the hot path — including when several recurring
/// fingerprints alternate. Each worker shard walks the same precomputed
/// smooth-WRR order, so uncapped cached periods retain exact configured ratios;
/// workers do **not** share a single global interleaving (the intentional
/// contention tradeoff).
///
/// On a cache miss, publishers use `Mutex::try_lock` so rebuilds stay
/// contention-bounded and never block the hot path. Empty cache slots fill
/// immediately; once the cache is full, further publishes are rate-sampled
/// ([`WRR_MISS_PUBLISH_SAMPLE`]). Contending missers and unsampled misses
/// **never** build an ephemeral smooth schedule — they take an allocation-free
/// O(candidate) weighted lottery (or all-zero round-robin) over eligible
/// positive-weight targets. That fallback preserves reachability and safety
/// but does **not** claim exact smooth-WRR interleaving. The lock is never
/// held across `.await`.
///
/// # Why there is no invalidate flag
///
/// A schedule is a pure function of `(fingerprint, immutable target weights)`
/// for a given [`LoadBalancer`] generation. Config reload swaps the balancer
/// `Arc` through [`LoadBalancerCache`]'s `ArcSwap`, so schedules cannot bleed
/// across target-set generations. Recovering a target either changes the
/// fingerprint (miss → rebuild) or restores a previously cached fingerprint
/// whose order is still correct — a boolean `invalidate` is unnecessary and
/// would race with concurrent publishers (`store(true)` lost to a late
/// `store(false)`). See `wrr_recovery_reuses_cached_fingerprint_schedule`.
///
/// # Bounded state / wrap semantics
///
/// At most [`WRR_SCHEDULE_CACHE_SLOTS`] schedules are retained (strict memory
/// bound). Each shard counter is `u64` and indexes with `% order.len()`.
/// Wrapping is well-defined and does not bias the schedule's long-run ratios.
/// Config-valid schedules are capped at [`WRR_MAX_SCHEDULE_LEN`]; larger exact
/// periods are deterministically apportioned while preserving every positive-
/// weight target, then smoothed over the complete bounded period. Those capped
/// 8192-entry schedules are bounded approximations of the exact period — they
/// retain every positive-weight target but do not claim exact configured ratios
/// for pathological weight products that exceed the cap.
///
/// Smooth construction itself is additionally bounded by
/// [`WRR_SMOOTH_BUILD_MAX_WORK`] (`schedule_steps × positive_candidates`). When
/// that work budget would be exceeded, the publisher stores an exact-key
/// lottery-only sentinel (empty order, `!zero_weight`) so the fingerprint does
/// not repeatedly attempt the quadratic build; hits then use the same
/// allocation-free lottery / all-zero RR as the miss path.
struct WrrLaneState {
    /// Bounded fingerprint → schedule cache. Steady hits load matching slots
    /// with no lock and no per-selection allocation.
    slots: Box<[ArcSwap<WrrSchedule>]>,
    /// Round-robin index of the next slot to overwrite on publish.
    publish_cursor: AtomicU64,
    /// Cold-path publish gate — `try_lock` only; never blocks the hot path.
    rebuild: std::sync::Mutex<()>,
    /// `0` means this lane does not run WRR (e.g. non-WRR port override).
    target_len: usize,
    /// Steady-state cache hits (fingerprint matched a slot). Test builds only —
    /// never updated on the release hot path (avoids a second shared RMW).
    #[cfg(test)]
    cache_hits: AtomicU64,
    /// Successful schedule publishes into the bounded cache.
    rebuilds: AtomicU64,
    /// Allocation-free miss-fallback selections (miss path only; not the
    /// steady-state hit path).
    miss_fallbacks: CachePadded<AtomicU64>,
    /// Rate-sample counter for full-cache replacement publishes.
    miss_publish_tickets: AtomicU64,
    /// Seed source for newly published schedules. Distinct seeds avoid a herd
    /// of concurrent first-fill publishes all choosing entry zero.
    schedule_seed: AtomicU64,
}

impl std::fmt::Debug for WrrLaneState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<String> = self
            .slots
            .iter()
            .map(|slot| {
                let guard = slot.load();
                match &guard.key {
                    WrrScheduleKey::Invalid => "invalid".to_string(),
                    WrrScheduleKey::Bitset(bits) => format!("bitset:{bits:032x}"),
                    WrrScheduleKey::Indices(indices) => {
                        format!("indices(len={})", indices.len())
                    }
                }
            })
            .collect();
        let mut debug = f.debug_struct("WrrLaneState");
        debug
            .field("target_len", &self.target_len)
            .field("rebuilds", &self.rebuilds.load(Ordering::Relaxed))
            .field(
                "miss_fallbacks",
                &self.miss_fallbacks.load(Ordering::Relaxed),
            )
            .field("slot_keys", &keys);
        #[cfg(test)]
        debug.field("cache_hits", &self.cache_hits.load(Ordering::Relaxed));
        debug.finish()
    }
}

impl WrrLaneState {
    fn empty_slots() -> Box<[ArcSwap<WrrSchedule>]> {
        (0..WRR_SCHEDULE_CACHE_SLOTS)
            .map(|_| ArcSwap::from_pointee(WrrSchedule::invalid()))
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }

    fn inactive() -> Self {
        Self {
            slots: Vec::new().into_boxed_slice(),
            publish_cursor: AtomicU64::new(0),
            rebuild: std::sync::Mutex::new(()),
            target_len: 0,
            #[cfg(test)]
            cache_hits: AtomicU64::new(0),
            rebuilds: AtomicU64::new(0),
            miss_fallbacks: CachePadded::new(AtomicU64::new(0)),
            miss_publish_tickets: AtomicU64::new(0),
            schedule_seed: AtomicU64::new(0),
        }
    }

    fn new(target_len: usize) -> Self {
        if target_len == 0 {
            return Self::inactive();
        }
        Self {
            slots: Self::empty_slots(),
            publish_cursor: AtomicU64::new(0),
            rebuild: std::sync::Mutex::new(()),
            target_len,
            #[cfg(test)]
            cache_hits: AtomicU64::new(0),
            rebuilds: AtomicU64::new(0),
            miss_fallbacks: CachePadded::new(AtomicU64::new(0)),
            miss_publish_tickets: AtomicU64::new(0),
            schedule_seed: AtomicU64::new(0),
        }
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.target_len > 0
    }

    /// Load a cached bitset schedule without recording a hit.
    #[inline]
    fn lookup_bitset_schedule(
        &self,
        fingerprint: u128,
    ) -> Option<arc_swap::Guard<Arc<WrrSchedule>>> {
        for slot in self.slots.iter() {
            let guard = slot.load();
            if matches!(&guard.key, WrrScheduleKey::Bitset(value) if *value == fingerprint) {
                return Some(guard);
            }
        }
        None
    }

    /// Load a cached >128-target schedule by exact ordered membership.
    #[inline]
    fn lookup_vec_schedule(
        &self,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
    ) -> Option<arc_swap::Guard<Arc<WrrSchedule>>> {
        for slot in self.slots.iter() {
            let guard = slot.load();
            let WrrScheduleKey::Indices(indices) = &guard.key else {
                continue;
            };
            if indices.len() == candidates.len()
                && indices
                    .iter()
                    .copied()
                    .eq(candidates.iter().map(|(idx, _)| *idx))
            {
                return Some(guard);
            }
        }
        None
    }

    /// Steady-state bitset hit: lookup (+ test-only hit counter).
    #[inline]
    fn hit_bitset_schedule(&self, fingerprint: u128) -> Option<arc_swap::Guard<Arc<WrrSchedule>>> {
        let guard = self.lookup_bitset_schedule(fingerprint)?;
        #[cfg(test)]
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(guard)
    }

    /// Steady-state Vec hit: exact lookup (+ test-only hit counter).
    #[inline]
    fn hit_vec_schedule(
        &self,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
    ) -> Option<arc_swap::Guard<Arc<WrrSchedule>>> {
        let guard = self.lookup_vec_schedule(candidates)?;
        #[cfg(test)]
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(guard)
    }

    #[inline]
    fn next_schedule_seed(&self) -> u64 {
        self.schedule_seed.fetch_add(1, Ordering::Relaxed)
    }

    #[inline]
    fn next_miss_fallback(&self) -> u64 {
        self.miss_fallbacks.fetch_add(1, Ordering::Relaxed)
    }

    /// True when at least one cache slot has never been published.
    #[inline]
    fn has_free_slot(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| matches!(&slot.load().key, WrrScheduleKey::Invalid))
    }

    /// Whether a locked miss may build+publish a schedule.
    ///
    /// Empty slots always fill. Full-cache replacement is rate-sampled so
    /// sustained fingerprint churn cannot allocate on every request.
    #[inline]
    fn should_publish_on_miss(&self) -> bool {
        if self.has_free_slot() {
            return true;
        }
        let ticket = self.miss_publish_tickets.fetch_add(1, Ordering::Relaxed);
        ticket.is_multiple_of(WRR_MISS_PUBLISH_SAMPLE)
    }

    /// Publish `schedule` into the next round-robin slot (caller holds try-lock).
    fn publish_schedule(&self, schedule: Arc<WrrSchedule>) {
        let slot_count = self.slots.len();
        if slot_count == 0 {
            return;
        }
        let idx = (self.publish_cursor.fetch_add(1, Ordering::Relaxed) as usize) % slot_count;
        self.slots[idx].store(schedule);
        self.rebuilds.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    #[inline]
    fn cache_stats(&self) -> (u64, u64) {
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.rebuilds.load(Ordering::Relaxed),
        )
    }

    /// `(schedule_publishes, allocation_free_miss_fallbacks)` for diagnostics/tests.
    #[inline]
    fn schedule_counters(&self) -> (u64, u64) {
        (
            self.rebuilds.load(Ordering::Relaxed),
            self.miss_fallbacks.load(Ordering::Relaxed),
        )
    }
}

/// Greatest common divisor for shrinking WRR schedule length.
#[inline]
fn wrr_gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a
}

/// Result of building a smooth-WRR order for one healthy weight set.
#[derive(Debug)]
enum WrrOrderBuild {
    /// Exact or weight-bounded NGINX smooth-WRR sequence.
    Smooth(Box<[usize]>),
    /// Every weight was zero — callers publish an all-zero RR schedule.
    ZeroWeight,
    /// Construction work would exceed [`WRR_SMOOTH_BUILD_MAX_WORK`]. Callers
    /// publish a lottery-only sentinel for the exact healthy-set key.
    LotteryOnly,
}

/// Bound a normalized WRR period without starving positive-weight targets.
///
/// Each target first receives one slot. Remaining slots are apportioned by the
/// largest-remainder method in original target order for deterministic ties.
/// Config validation limits upstreams to fewer targets than the normal cap;
/// `max` also keeps direct internal construction safe if that invariant changes.
fn bound_wrr_weights(normalized: &[(usize, u64)], total_weight: u64) -> Vec<(usize, i64)> {
    let schedule_len = WRR_MAX_SCHEDULE_LEN.max(normalized.len());
    if total_weight <= schedule_len as u64 {
        return normalized
            .iter()
            .map(|&(idx, weight)| (idx, weight as i64))
            .collect();
    }

    let remaining = schedule_len.saturating_sub(normalized.len());
    let denominator = u128::from(total_weight).max(1);
    let mut apportioned = Vec::with_capacity(normalized.len());
    let mut remainders = Vec::with_capacity(normalized.len());
    let mut assigned = normalized.len();

    for (slot, &(idx, weight)) in normalized.iter().enumerate() {
        let numerator = u128::from(weight).saturating_mul(remaining as u128);
        let extra = usize::try_from(numerator / denominator).unwrap_or(usize::MAX);
        let slots = (extra as u64).saturating_add(1);
        apportioned.push((idx, slots.min(i64::MAX as u64) as i64));
        remainders.push((slot, numerator % denominator));
        assigned = assigned.saturating_add(extra);
    }

    remainders.sort_unstable_by(|(slot_a, remainder_a), (slot_b, remainder_b)| {
        remainder_b
            .cmp(remainder_a)
            .then_with(|| slot_a.cmp(slot_b))
    });
    let leftover = schedule_len.saturating_sub(assigned);
    for &(slot, _) in remainders.iter().take(leftover) {
        apportioned[slot].1 = apportioned[slot].1.saturating_add(1);
    }
    apportioned
}

/// Build a smooth-WRR order for `(target_index, weight)` pairs with weight > 0.
///
/// Returns [`WrrOrderBuild::LotteryOnly`] when the quadratic NGINX loop would
/// exceed [`WRR_SMOOTH_BUILD_MAX_WORK`], so callers can publish an exact-key
/// sentinel instead of blocking a Tokio worker on a pathological build.
fn build_smooth_wrr_order(weighted: &[(usize, u32)]) -> WrrOrderBuild {
    let mut gcd = 0u32;
    for &(_, weight) in weighted {
        if weight == 0 {
            continue;
        }
        gcd = if gcd == 0 {
            weight
        } else {
            wrr_gcd(gcd, weight)
        };
    }
    if gcd == 0 {
        return WrrOrderBuild::ZeroWeight;
    }

    let normalized: Vec<(usize, u64)> = weighted
        .iter()
        .filter(|(_, weight)| *weight > 0)
        .map(|&(idx, weight)| (idx, u64::from(weight / gcd)))
        .collect();
    let total_weight: u64 = normalized.iter().map(|(_, weight)| *weight).sum();
    let bounded = bound_wrr_weights(&normalized, total_weight);
    let bounded_total: i64 = bounded.iter().map(|(_, weight)| *weight).sum();
    if bounded_total <= 0 {
        return WrrOrderBuild::ZeroWeight;
    }

    let steps = bounded_total as usize;
    let positive_candidates = bounded.len();
    match (steps as u64).checked_mul(positive_candidates as u64) {
        Some(work) if work <= WRR_SMOOTH_BUILD_MAX_WORK => {}
        _ => return WrrOrderBuild::LotteryOnly,
    }

    let mut current = vec![0i64; positive_candidates];
    let mut order = Vec::with_capacity(steps);
    for _ in 0..steps {
        let mut best_slot = 0usize;
        let mut best_current = i64::MIN;
        for (slot, &(_, weight)) in bounded.iter().enumerate() {
            current[slot] = current[slot].saturating_add(weight);
            if current[slot] > best_current {
                best_current = current[slot];
                best_slot = slot;
            }
        }
        current[best_slot] = current[best_slot].saturating_sub(bounded_total);
        order.push(bounded[best_slot].0);
    }
    WrrOrderBuild::Smooth(order.into_boxed_slice())
}

/// Resolve a schedule original-index into a >128-target candidate slice.
///
/// All Vec candidate construction paths retain ascending original-index order
/// (enumerate / filter / locality masks, with passive readmits re-sorted), so
/// steady-state hits use `binary_search_by_key` — O(log n), allocation-free.
#[inline]
fn resolve_wrr_vec_candidate<'a>(
    candidates: &[(usize, &'a Arc<UpstreamTarget>)],
    orig_idx: usize,
) -> Option<&'a Arc<UpstreamTarget>> {
    match candidates.binary_search_by_key(&orig_idx, |(idx, _)| *idx) {
        Ok(pos) => Some(candidates[pos].1),
        Err(_) => None,
    }
}

/// Health context passed to target selection, bundling both active (shared
/// per-upstream) and passive (per-proxy) unhealthy target state.
///
/// A target is filtered out if it appears in EITHER:
/// - `active_unhealthy`: keyed by `namespace|upstream_id::host:port` (matches `LoadBalancer.target_keys`)
/// - `proxy_passive`: the calling proxy's `ProxyHealthState.unhealthy` map,
///   keyed by plain `host:port` (matches `LoadBalancer.host_port_keys`) —
///   resolved once via the outer `passive_health` DashMap before calling `select_target`
pub struct HealthContext<'a> {
    /// Shared active-probe ejections. The balancer projects this map onto its
    /// own targets once per map generation and reuses that snapshot until the
    /// checker publishes a change, so unrelated upstreams' probe flips never
    /// force a per-selection rescan of this upstream's keys.
    pub active_unhealthy: &'a ActiveUnhealthyTargets,
    /// Pre-resolved per-proxy passive health state. `None` means no passive
    /// failures have been recorded for this proxy (all targets healthy).
    /// Resolved from `HealthChecker.passive_health.get(proxy_id)` at the call
    /// site — one outer DashMap lookup amortized across all targets.
    pub proxy_passive: Option<Arc<ProxyHealthState>>,
    /// Maximum percentage of targets (0-100) that may be ejected simultaneously
    /// via passive health checks. When the ejection count would exceed
    /// Envoy's integer percentage gate, the earliest passive ejections are
    /// re-admitted to keep the effective ejection count within the cap. This
    /// includes allowing zero ejections for small pools. `None` = no cap
    /// (default behavior).
    pub max_ejection_percent: Option<u8>,
    /// Minimum percentage of targets (0-100) that must remain healthy for
    /// passive outlier detection to remain active (Envoy / Istio
    /// `outlierDetection.minHealthPercent`). When applying passive ejections
    /// (after any `max_ejection_percent` cap) would leave the pool's healthy
    /// percentage strictly below this floor, passive outlier detection is
    /// disabled for this selection and all passive-only ejections are
    /// re-admitted. `None` or `Some(0)` disables the floor (default).
    pub min_health_percent: Option<u8>,
}

/// How many of `ejected_in_scope` passive-only ejections the `max_ejection_percent`
/// cap forces back into rotation for a candidate pool of `total_targets`.
///
/// Callers re-admit that many ejections in ascending `(ejected_at_tick_ms,
/// index)` order — earliest first, matching outlier-detection recovery
/// intuition (targets that have waited longest get the first chance), with
/// the index tie-break making the readmitted set deterministic.
fn passive_readmit_count_by_max(
    ejected_in_scope: usize,
    total_targets: usize,
    max_ejection_percent: Option<u8>,
) -> usize {
    if ejected_in_scope == 0 || total_targets == 0 {
        return 0;
    }
    match max_ejection_percent {
        None => 0,
        Some(max_pct) => {
            // Envoy admits a prospective ejection when
            // `(currently_ejected + 1) * 100 / host_count <= max_ejection_percent`.
            // The largest retained count satisfying that integer gate is
            // `floor((n * (pct + 1) - 1) / 100)`; unlike `floor(n * pct / 100)`,
            // this also preserves boundary cases such as one of three hosts at 33%.
            let max_ejected = ((total_targets as u64)
                .saturating_mul(u64::from(max_pct).saturating_add(1))
                .saturating_sub(1)
                / 100) as usize;
            let max_ejected = max_ejected.min(total_targets);
            ejected_in_scope.saturating_sub(max_ejected)
        }
    }
}

/// Envoy outlier-detection panic floor:
/// `floor(healthy * 100 / total) < min_health_percent`, which is exact
/// integer-equivalent to `healthy * 100 < total * min_health_percent`.
/// Returns `false` when `min_health_percent` is `None`, `Some(0)`, or
/// `total == 0`.
#[inline]
fn below_min_health_floor(healthy: usize, total: usize, min_health_percent: Option<u8>) -> bool {
    let Some(min_pct) = min_health_percent.filter(|&p| p > 0) else {
        return false;
    };
    if total == 0 {
        return false;
    }
    (healthy as u64).saturating_mul(100) < (total as u64).saturating_mul(u64::from(min_pct))
}

/// Sentinel generation that never matches a live [`ActiveUnhealthyTargets`]
/// generation, so a freshly built balancer always computes its first snapshot.
const ACTIVE_ELIGIBILITY_UNSET: u64 = u64::MAX;

/// Upper bound on cached per-proxy passive projections one balancer keeps.
/// An upstream is normally routed by one or a few proxies; past this many the
/// least recently refreshed entry is evicted and simply recomputed on demand.
const PASSIVE_ELIGIBILITY_TABLE_CAP: usize = 32;

/// Cached projection of one proxy's passive ejection map onto one balancer's
/// targets, tagged with the [`crate::health_check::PassiveUnhealthyTargets`]
/// generation it was computed from. Rebuilt only when that proxy ejects or
/// recovers a target; the balancer itself is rebuilt on reload, which drops
/// the whole table, so index alignment can never go stale.
struct PassiveEligibility {
    /// [`ProxyHealthState::id`] this projection belongs to.
    proxy_id: u64,
    generation: u64,
    /// Word-packed per-target bits: bit `i` set means target `i` is in the
    /// proxy's passive ejection map. `ceil(n / 64)` words.
    ejected: Box<[u64]>,
    /// The same ejections as `(index, ejected_at_tick_ms)`, sorted ascending
    /// by `(tick, index)` — the order the max-ejection cap re-admits in — so
    /// selection walks it without sorting or allocating.
    ejected_by_age: Box<[(usize, u64)]>,
}

impl PassiveEligibility {
    #[inline]
    fn is_ejected(&self, idx: usize) -> bool {
        self.ejected
            .get(idx / 64)
            .is_some_and(|word| word & (1u64 << (idx % 64)) != 0)
    }

    /// Bitset-path view (`n <= MAX_BITSET_TARGETS`): the low 128 bits as a
    /// `u128` ejected mask.
    #[inline]
    fn ejected_u128(&self) -> u128 {
        let lo = self.ejected.first().copied().unwrap_or(0) as u128;
        let hi = self.ejected.get(1).copied().unwrap_or(0) as u128;
        lo | (hi << 64)
    }
}

/// Borrow of a [`PassiveEligibility`] that keeps its backing storage alive:
/// either the lock-free table snapshot it lives in (hit) or the freshly built
/// projection (miss). No refcount traffic on the hit path.
enum PassiveEligibilityRef {
    Cached(arc_swap::Guard<Arc<Vec<Arc<PassiveEligibility>>>>, usize),
    Fresh(Arc<PassiveEligibility>),
}

impl std::ops::Deref for PassiveEligibilityRef {
    type Target = PassiveEligibility;

    #[inline]
    fn deref(&self) -> &PassiveEligibility {
        match self {
            Self::Cached(table, index) => &table[*index],
            Self::Fresh(fresh) => fresh,
        }
    }
}

/// Cached projection of the shared active-unhealthy map onto one balancer's
/// targets, tagged with the [`ActiveUnhealthyTargets`] generation it was
/// computed from. Recomputed only when that map's generation moves — i.e.
/// when an active probe flips a target in the map this balancer is handed —
/// never per selection.
struct ActiveEligibility {
    /// [`ActiveUnhealthyTargets::id`] of the map this was projected from.
    map_id: u64,
    generation: u64,
    /// Word-packed per-target bits: bit `i` set means target `i` is
    /// active-unhealthy. `ceil(n / 64)` words; empty when `n == 0`.
    unhealthy: Box<[u64]>,
    /// `true` when at least one bit is set. The all-healthy common case
    /// short-circuits on this without reading `unhealthy`.
    any_unhealthy: bool,
}

impl ActiveEligibility {
    fn unset() -> Self {
        Self {
            map_id: 0,
            generation: ACTIVE_ELIGIBILITY_UNSET,
            unhealthy: Box::default(),
            any_unhealthy: false,
        }
    }

    #[inline]
    fn is_unhealthy(&self, idx: usize) -> bool {
        self.unhealthy
            .get(idx / 64)
            .is_some_and(|word| word & (1u64 << (idx % 64)) != 0)
    }

    /// Bitset-path view (`n <= MAX_BITSET_TARGETS`): the low 128 bits as a
    /// `u128` unhealthy mask.
    #[inline]
    fn unhealthy_u128(&self) -> u128 {
        let lo = self.unhealthy.first().copied().unwrap_or(0) as u128;
        let hi = self.unhealthy.get(1).copied().unwrap_or(0) as u128;
        lo | (hi << 64)
    }
}

/// Parsed strategy for resolving the hash key used by consistent hashing.
/// Pre-computed at config-reload time so the request path does no string parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashOnStrategy {
    /// Hash on client IP address (default).
    Ip,
    /// Hash on the value of a request header (lowercased name).
    Header(String),
    /// Hash on the value of a request cookie.
    Cookie(String),
}

impl HashOnStrategy {
    /// Parse a `hash_on` config string into a strategy.
    ///
    /// Accepted formats:
    /// - `None` or `"ip"` → `HashOnStrategy::Ip`
    /// - `"header:<name>"` → `HashOnStrategy::Header(name)` (lowercased)
    /// - `"cookie:<name>"` → `HashOnStrategy::Cookie(name)`
    pub fn parse(hash_on: Option<&str>) -> Self {
        match hash_on {
            None | Some("ip") | Some("") => Self::Ip,
            Some(s) if s.starts_with("header:") => {
                let name = s["header:".len()..].trim();
                if !crate::config::types::is_valid_http_token(name) {
                    Self::Ip
                } else {
                    Self::Header(name.to_ascii_lowercase())
                }
            }
            Some(s) if s.starts_with("cookie:") => {
                let name = s["cookie:".len()..].trim();
                if !crate::config::types::is_valid_http_token(name) {
                    Self::Ip
                } else {
                    Self::Cookie(name.to_string())
                }
            }
            Some(_) => Self::Ip, // Unknown format, fall back to IP
        }
    }
}

/// Default EWMA smoothing factor, stored as fixed-point with 1000 = 1.0.
/// 300 = 0.3 — gives recent samples ~30% influence per update, balancing
/// responsiveness to latency changes against noise from individual spikes.
const DEFAULT_EWMA_ALPHA_FP: u64 = 300;

/// Fixed-point scale factor for EWMA alpha (1000 = 1.0).
const EWMA_SCALE: u64 = 1000;

/// Number of latency samples per target before switching from round-robin
/// warm-up to latency-based selection. Ensures every target gets enough
/// traffic to establish a meaningful baseline before the algorithm starts
/// preferring the lowest-latency target.
const LATENCY_WARMUP_THRESHOLD: u64 = 5;

/// Sentinel value indicating no latency has been recorded yet.
const LATENCY_UNSET: u64 = u64::MAX;

/// Fixed-point scale used when splitting locality-level distribute weights
/// across endpoints in the same matching locality.
const LOCALITY_DISTRIBUTE_WEIGHT_SCALE: u64 = 1_000_000;

/// Whether a target is a LOCAL (same-cluster) endpoint for strict local-first
/// locality LB. Keyed on the RESERVED, un-spoofable remote-provenance tag
/// [`crate::modes::mesh::multicluster::MESH_REMOTE_TAG`] (`mesh.remote`) carrying
/// the discoverer's exact internal value
/// [`crate::modes::mesh::multicluster::MESH_REMOTE_TAG_VALUE`] (`"true"`). That tag
/// is stamped ONLY by the service discoverer, from a workload's
/// `remote_provenance` flag set at remote-poll INGESTION — NOT from a locality
/// string prefix, and NOT from `cluster`-name equality. It is trustworthy here
/// because two things guarantee only the discoverer can set it: (1) the provenance
/// flag never crosses a wire/file boundary, and (2) every target builder that
/// copies operator/workload labels into `UpstreamTarget.tags` (east-west, egress
/// ServiceEntry) strips the reserved `mesh.*` namespace first
/// ([`crate::modes::mesh::multicluster::strip_reserved_mesh_tags`]), so a
/// hand-authored `mesh.remote: "true"` label can never reach a target. Checking
/// the exact VALUE (not mere key presence) is belt-and-suspenders. A real local
/// Kubernetes region named `remote-<something>` carries no provenance tag and
/// stays LOCAL. A target without the marker (local-cluster, non-mesh, or
/// operator-authored) is local. Used at construction to precompute
/// `LoadBalancer.local_locality_mask`.
#[inline]
fn target_is_local(target: &UpstreamTarget) -> bool {
    target
        .tags
        .get(crate::modes::mesh::multicluster::MESH_REMOTE_TAG)
        .map(String::as_str)
        != Some(crate::modes::mesh::multicluster::MESH_REMOTE_TAG_VALUE)
}

/// Whether a target is a CROSS-CLUSTER east-west GATEWAY target — a SNI-
/// passthrough gateway endpoint materialized by
/// `append_cross_cluster_mesh_targets` (tagged
/// [`crate::proxy::mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG`] = `"true"`). Such a
/// target is categorically a FAILOVER: the remote gateway LB-picks the backend
/// (so the client cannot steer it to its expected trust domain), and WebSocket
/// over the cross-cluster path is unsupported. When ANY candidate is one, the
/// balancer enforces local-first selection on the no-source-locality path even
/// while `locality_lb_strict` is at its default `false` — otherwise a service
/// with healthy LOCAL endpoints would round-robin onto the remote gateway
/// instead of using it only as failover. See
/// `LoadBalancer.cross_cluster_failover_present`.
#[inline]
fn target_is_cross_cluster(target: &UpstreamTarget) -> bool {
    target
        .tags
        .get(crate::proxy::mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG)
        .map(String::as_str)
        == Some("true")
}

/// Sentinel in `LoadBalancer.srv_priorities` for an UNPRIORITIZED target — one
/// carrying no `ferrum.srv.priority` tag.
///
/// `u32` (not `u16`) precisely so the sentinel is OUTSIDE the RFC 2782 priority
/// domain: `65535` is a legal SRV priority and must stay distinguishable from
/// "no tier". Unprioritized targets are eligible in EVERY tier — see
/// [`LoadBalancer::filter_srv_priority_bitset`].
const SRV_PRIORITY_NONE: u32 = u32::MAX;

/// Pre-compute the per-target RFC 2782 SRV priority map for one upstream
/// (issue #4291).
///
/// Returns an EMPTY `Vec` — SRV tier selection disabled, request path
/// unchanged — in every one of these cases:
///
/// * No target carries [`crate::service_discovery::SRV_PRIORITY_TAG`]. This is
///   every non-DNS-SD upstream, so the feature costs those upstreams one
///   `is_empty()` branch per selection and nothing else.
/// * Fewer than two DISTINCT priorities are present. With a single tier the
///   filter is provably a no-op (the best tier is that tier, plus the always-
///   eligible unprioritized targets, i.e. the whole pool), so skipping it is
///   behavior-preserving and keeps the hot path off the filter entirely.
/// * Any tag value is not a canonical decimal `u16`
///   ([`crate::service_discovery::parse_srv_priority_tag`]).
/// * More distinct tiers than
///   [`crate::service_discovery::MAX_SRV_PRIORITY_TIERS`].
///
/// The last two cases FAIL OPEN, by design. The tag is an internal contract
/// that only `dns_sd::targets_from_srv_records` writes, and it writes canonical
/// values within the tier bound; operator config carrying the reserved
/// `ferrum.srv.*` namespace is rejected at admission by
/// `Upstream::validate_operator_provided_fields`, and label-copying target
/// builders strip it via `strip_reserved_srv_tags`. So a malformed or
/// over-cardinality map means the contract was violated, and the only safe
/// response is to stop making tier decisions from it. Note the direction of the
/// failure mode: because a bad value disables tiering rather than defining one,
/// no injected tag can ever manufacture a preference that promotes or demotes a
/// target relative to what the DNS zone published — the worst an injection can
/// do is restore pre-#4291 flat selection, which is logged.
fn build_srv_priorities(upstream_id: &str, targets: &[UpstreamTarget]) -> Vec<u32> {
    let mut priorities: Vec<u32> = Vec::new();
    let mut tagged = 0usize;
    let mut distinct: Vec<u16> = Vec::new();

    for target in targets {
        let Some(raw) = target.tags.get(crate::service_discovery::SRV_PRIORITY_TAG) else {
            priorities.push(SRV_PRIORITY_NONE);
            continue;
        };
        tagged += 1;
        let Some(priority) = crate::service_discovery::parse_srv_priority_tag(raw) else {
            tracing::warn!(
                upstream = %upstream_id,
                "Upstream carries a malformed RFC 2782 SRV priority tag; SRV priority-tier \
                 selection is disabled for this upstream and every target stays eligible"
            );
            return Vec::new();
        };
        if !distinct.contains(&priority) {
            if distinct.len() == crate::service_discovery::MAX_SRV_PRIORITY_TIERS {
                tracing::warn!(
                    upstream = %upstream_id,
                    max_tiers = crate::service_discovery::MAX_SRV_PRIORITY_TIERS,
                    "Upstream carries more RFC 2782 SRV priority tiers than the bound; SRV \
                     priority-tier selection is disabled for this upstream"
                );
                return Vec::new();
            }
            distinct.push(priority);
        }
        priorities.push(u32::from(priority));
    }

    if tagged == 0 || distinct.len() < 2 {
        return Vec::new();
    }
    priorities
}

/// Permille (‰) of mixed-warm-up selections that explore sub-threshold
/// (unwarmed) targets via round-robin among them.
///
/// Bounds late-joiner / never-sampled exploration so a persistently failing
/// unsampled target cannot pin 100% of traffic. Healthy late joiners still
/// receive a fair share of exploration traffic to establish a baseline.
const LATENCY_WARMUP_EXPLORE_PERMILLE: u64 = 100; // 10%

/// Select an unwarmed peer slot for a mixed-warm-up ticket.
///
/// Uses a golden-ratio scramble of `ticket` so short observation windows
/// still see ~`LATENCY_WARMUP_EXPLORE_PERMILLE` rate and distribute those
/// selections across every unwarmed peer. A contiguous
/// `ticket % 1000 < permille` test fails that contract: the first 200
/// selections after a zeroed counter would explore 50% of the time, while
/// deriving the peer slot from `ticket / 1000` would send that whole window to
/// one late joiner.
#[inline]
fn unwarmed_explore_slot(ticket: u64, unwarmed_count: usize) -> Option<usize> {
    if unwarmed_count == 0 {
        return None;
    }
    let scrambled = golden_ratio_hash(ticket);
    if (scrambled % 1000) >= LATENCY_WARMUP_EXPLORE_PERMILLE {
        return None;
    }
    Some(((scrambled / 1000) % unwarmed_count as u64) as usize)
}

/// Synthetic EWMA sample (microseconds) recorded for a failed dispatch
/// attempt. Counts toward the warm-up threshold and penalizes the target so
/// a target that fails every request exits warm-up with a poor score instead
/// of staying in warm-up forever. 1 second is deliberately worse than
/// typical healthy TTFB while still finite for EWMA math.
const LATENCY_FAILURE_PENALTY_US: u64 = 1_000_000;

/// Result of a target selection, indicating whether the selection was from
/// healthy targets or a degraded-mode fallback (all targets were unhealthy).
#[derive(Debug, Clone)]
pub struct TargetSelection {
    /// The selected upstream target, wrapped in `Arc` so that load balancer
    /// selection is a cheap pointer bump instead of cloning the full struct
    /// (host String + port + weight + tags HashMap + path Option) per request.
    pub target: Arc<UpstreamTarget>,
    /// True when all targets were marked unhealthy and this selection is a
    /// best-effort fallback. Callers should propagate this as an
    /// `X-Gateway-Upstream-Status: degraded` response header so clients
    /// and ops teams can distinguish degraded-mode routing from normal routing.
    pub is_fallback: bool,
}

/// All load-balancer state swapped as a single unit so readers never see
/// new balancer entries paired with a stale upstream index (or vice versa).
///
/// Every published snapshot holds the same targets for an upstream in both
/// maps. An index entry's `targets` is therefore the live set, discovered
/// targets included, and not the authored list in `GatewayConfig.upstreams`.
pub struct LoadBalancerCacheInner {
    balancers: HashMap<String, Arc<LoadBalancer>>,
    /// O(1) upstream lookup by ID (avoids linear scan of config.upstreams).
    upstreams: HashMap<String, Arc<Upstream>>,
}

thread_local! {
    /// Reusable scratch buffer for `namespace|upstream_id` runtime keys.
    ///
    /// Every borrow is strictly synchronous inside a single lookup helper, is
    /// never held across an `await`, and never re-enters (the returned data is a
    /// borrow of the snapshot map or an owned/cloned value, never a borrow of
    /// this buffer). This keeps hot-path balancer/upstream lookups
    /// allocation-free in steady state.
    static RUNTIME_KEY_BUF: std::cell::RefCell<String> =
        std::cell::RefCell::new(String::with_capacity(64));
}

/// Zero-allocation lookup in a production upstream snapshot keyed by
/// canonical `namespace|id`.
///
/// The returned reference borrows from `map`, not from the thread-local
/// scratch buffer. Callers must not hold the result across an `await`.
#[inline]
pub(crate) fn lookup_namespaced_upstream<'a>(
    map: &'a HashMap<String, Arc<Upstream>>,
    namespace: &str,
    upstream_id: &str,
) -> Option<&'a Arc<Upstream>> {
    RUNTIME_KEY_BUF.with(|buf| {
        let mut key = buf.borrow_mut();
        crate::config::db_backend::write_namespaced_runtime_key(&mut key, namespace, upstream_id);
        map.get(key.as_str())
    })
}

impl LoadBalancerCacheInner {
    /// Access the upstream index for custom code that needs direct lookup.
    #[inline]
    pub fn upstreams(&self) -> &HashMap<String, Arc<Upstream>> {
        &self.upstreams
    }

    /// Every target the balancers can select, authored and discovered.
    ///
    /// Reads the balancers, which are what requests are sent to. Cold path.
    pub fn selectable_targets(&self) -> impl Iterator<Item = &UpstreamTarget> {
        self.balancers
            .values()
            .filter(|balancer| !balancer.closed)
            .flat_map(|balancer| balancer.targets.iter().map(Arc::as_ref))
    }

    /// The targets one upstream's balancer can select. Cold path.
    pub(crate) fn selectable_targets_of(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> impl Iterator<Item = &UpstreamTarget> {
        self.balancer(namespace, upstream_id)
            .into_iter()
            .flat_map(|balancer| balancer.targets.iter().map(Arc::as_ref))
    }

    /// Zero-allocation balancer lookup by namespace-qualified runtime key.
    /// `None` also for an upstream that refuses every connection.
    ///
    /// The returned reference borrows from `self`, not from the thread-local
    /// scratch buffer, so the buffer borrow is released before the caller uses
    /// the result.
    #[inline]
    pub(crate) fn balancer(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> Option<&Arc<LoadBalancer>> {
        RUNTIME_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            crate::config::db_backend::write_namespaced_runtime_key(
                &mut key,
                namespace,
                upstream_id,
            );
            self.balancers
                .get(key.as_str())
                .filter(|balancer| !balancer.closed)
        })
    }

    /// Zero-allocation upstream lookup by namespace-qualified runtime key.
    ///
    /// Like [`balancer`](Self::balancer), the returned reference borrows from
    /// `self`, not from the thread-local scratch buffer.
    #[inline]
    pub(crate) fn upstream(&self, namespace: &str, upstream_id: &str) -> Option<&Arc<Upstream>> {
        lookup_namespaced_upstream(&self.upstreams, namespace, upstream_id)
    }

    #[inline]
    pub fn get_balancer(&self, namespace: &str, upstream_id: &str) -> Option<Arc<LoadBalancer>> {
        self.balancer(namespace, upstream_id).cloned()
    }
}

/// Load balancer cache, rebuilt atomically on config change.
///
/// Individual `LoadBalancer` instances are wrapped in `Arc` so that
/// incremental updates can clone the HashMap cheaply (just Arc pointer
/// copies) and only allocate new `LoadBalancer` instances for changed
/// upstreams. Unchanged upstreams keep their exact same instance --
/// round-robin counters, WRR schedules, active connection counts, latency
/// EWMAs, and consistent hash rings are all preserved.
///
/// A rebuilt upstream (target-set change from service discovery, modified
/// upstream, or a full rebuild over a published snapshot) gets a fresh
/// `LoadBalancer`, but every target whose `host:port` survives in the same
/// namespace-qualified upstream keeps its live [`TargetRuntimeState`] --
/// active-connection count, latency EWMA, and latency sample count. Every
/// cache-side construction goes through `build_balancer_with_targets`, which
/// hands the currently published balancer to the constructor so surviving
/// targets adopt its slots.
pub struct LoadBalancerCache {
    inner: ArcSwap<LoadBalancerCacheInner>,
}

impl LoadBalancerCache {
    pub fn new(config: &GatewayConfig) -> Self {
        Self {
            inner: ArcSwap::new(Self::build_inner(config)),
        }
    }

    /// Rebuild every balancer from `config`.
    ///
    /// Targets that survive in the same upstream keep their live
    /// [`TargetRuntimeState`] from the currently published snapshot.
    pub fn rebuild(&self, config: &GatewayConfig) {
        let current = self.inner.load_full();
        self.inner
            .store(Self::build_inner_inheriting(config, Some(&*current)));
    }

    /// Build a snapshot from `config` alone, with no prior runtime state.
    ///
    /// Use [`Self::build_inner_inheriting`] when a published snapshot exists
    /// whose live connection counts and latency EWMAs must carry over.
    pub(crate) fn build_inner(config: &GatewayConfig) -> Arc<LoadBalancerCacheInner> {
        Self::build_inner_inheriting(config, None)
    }

    /// Build a snapshot from `config`, carrying each surviving target's live
    /// [`TargetRuntimeState`] over from `previous`.
    pub(crate) fn build_inner_inheriting(
        config: &GatewayConfig,
        previous: Option<&LoadBalancerCacheInner>,
    ) -> Arc<LoadBalancerCacheInner> {
        Arc::new(LoadBalancerCacheInner {
            balancers: Self::build_balancers(config, previous),
            upstreams: Self::build_upstream_index(config),
        })
    }

    pub(crate) fn store_inner(&self, inner: Arc<LoadBalancerCacheInner>) {
        self.inner.store(inner);
    }

    pub(crate) fn load_inner(&self) -> Arc<LoadBalancerCacheInner> {
        self.inner.load_full()
    }

    fn build_balancers(
        config: &GatewayConfig,
        previous: Option<&LoadBalancerCacheInner>,
    ) -> HashMap<String, Arc<LoadBalancer>> {
        let mut map = HashMap::with_capacity(config.upstreams.len());
        for upstream in &config.upstreams {
            let key = crate::config::db_backend::namespaced_runtime_key(
                &upstream.namespace,
                &upstream.id,
            );
            let prior = previous.and_then(|inner| inner.balancers.get(&key));
            let balancer =
                Self::build_balancer(&key, upstream, next_pool_revision(), prior.map(Arc::as_ref));
            map.insert(key, balancer);
        }
        map
    }

    /// Build the balancer for one upstream, inheriting surviving targets'
    /// live runtime state from `previous` (the balancer currently published
    /// under the same namespace-qualified runtime key), when there is one.
    fn build_balancer(
        runtime_key: &str,
        upstream: &Upstream,
        pool_revision: u64,
        previous: Option<&LoadBalancer>,
    ) -> Arc<LoadBalancer> {
        Self::build_balancer_with_targets(
            runtime_key,
            upstream,
            &upstream.targets,
            upstream.algorithm,
            upstream.hash_on.clone(),
            pool_revision,
            previous,
        )
    }

    /// [`Self::build_balancer`] with the target set, algorithm, and hash-on
    /// strategy supplied separately from `upstream`'s (service-discovery
    /// updates). The ONE place the cache constructs a `LoadBalancer`, so no
    /// rebuild path can skip handing over `previous`.
    fn build_balancer_with_targets(
        runtime_key: &str,
        upstream: &Upstream,
        targets: &[UpstreamTarget],
        algorithm: LoadBalancerAlgorithm,
        hash_on: Option<String>,
        pool_revision: u64,
        previous: Option<&LoadBalancer>,
    ) -> Arc<LoadBalancer> {
        let mut balancer = LoadBalancer::with_subsets_and_port_overrides(
            runtime_key,
            algorithm,
            targets,
            hash_on,
            upstream.subsets.as_deref(),
            Some(&upstream.port_overrides),
            upstream.health_checks.as_ref(),
            upstream.source_locality.as_deref(),
            &upstream.source_labels,
            upstream.locality_lb_setting.as_ref(),
            upstream.locality_lb_strict,
            previous,
        );
        balancer.pool_revision = pool_revision;
        balancer.closed = upstream.refuses_every_connection();
        balancer.departures = Departures::after(previous, &balancer);
        Arc::new(balancer)
    }

    fn build_upstream_index(config: &GatewayConfig) -> HashMap<String, Arc<Upstream>> {
        let mut map = HashMap::with_capacity(config.upstreams.len());
        for upstream in &config.upstreams {
            let key = crate::config::db_backend::namespaced_runtime_key(
                &upstream.namespace,
                &upstream.id,
            );
            map.insert(key, Arc::new(upstream.clone()));
        }
        map
    }

    /// Incrementally update only the changed upstreams.
    ///
    /// Clones the current `HashMap<String, Arc<LoadBalancer>>` (cheap — just
    /// Arc pointer copies for all 10k entries), then:
    /// - Removes deleted upstreams
    /// - Creates fresh `LoadBalancer` instances only for added/modified upstreams;
    ///   targets that survive a modification keep their live active-connection
    ///   counts, latency EWMAs, and sample counts ([`TargetRuntimeState`])
    /// - Unchanged upstreams keep their exact same `Arc<LoadBalancer>`, preserving
    ///   round-robin counters, WRR schedules, active connection counts, latency
    ///   EWMAs, and hash rings
    ///
    /// The upstream index follows the balancers. An added or modified entry is
    /// the value its new balancer was built from. Every other entry takes its
    /// fields from `full_new_config` and its targets from the balancer that
    /// stays installed, because `full_new_config` lists only authored targets.
    ///
    /// `current` must be the snapshot the result replaces, read and replaced
    /// under one lock: a target set published in between would be rolled back.
    /// `RequestEpochStore` does this for config and discovery publications.
    pub(crate) fn build_delta_inner(
        current: &LoadBalancerCacheInner,
        full_new_config: &GatewayConfig,
        added: &[Upstream],
        removed_ids: &[crate::config::db_backend::NamespacedResourceId],
        modified: &[Upstream],
    ) -> Arc<LoadBalancerCacheInner> {
        if added.is_empty() && removed_ids.is_empty() && modified.is_empty() {
            return Arc::new(LoadBalancerCacheInner {
                balancers: current.balancers.clone(),
                upstreams: current.upstreams.clone(),
            });
        }

        // Clone the current map -- O(n) Arc pointer copies, no LoadBalancer cloning
        let mut new_balancers = current.balancers.clone();

        // Remove deleted upstreams by namespace-qualified runtime key
        for resource in removed_ids {
            let key = resource.runtime_key();
            new_balancers.remove(&key);
        }

        // Create fresh LoadBalancer instances only for added/modified upstreams.
        // Surviving targets inherit their live runtime state from the balancer
        // currently published under the same key (a removed upstream was
        // dropped from `new_balancers` above, so it has nothing to inherit).
        //
        // The explicit added/modified values are authoritative for this staged
        // LB epoch: config publication may preserve a newer live
        // service-discovery target set there while `full_new_config` retains
        // the operator-authored static targets. Index the value the balancer
        // was built from.
        let mut new_upstreams = HashMap::with_capacity(full_new_config.upstreams.len());
        for upstream in added.iter().chain(modified.iter()) {
            let key = crate::config::db_backend::namespaced_runtime_key(
                &upstream.namespace,
                &upstream.id,
            );
            let previous = new_balancers.get(&key).map(Arc::as_ref);
            let pool_revision = match (previous, current.upstreams.get(&key)) {
                (Some(balancer), Some(installed)) if defines_same_pools(installed, upstream) => {
                    balancer.pool_revision
                }
                _ => next_pool_revision(),
            };
            let balancer = Self::build_balancer(&key, upstream, pool_revision, previous);
            new_balancers.insert(key.clone(), balancer);
            new_upstreams.insert(key, Arc::new(upstream.clone()));
        }

        // Every other upstream keeps its balancer, so its index entry keeps
        // that balancer's targets, including an installed empty set.
        for upstream in &full_new_config.upstreams {
            let key = crate::config::db_backend::namespaced_runtime_key(
                &upstream.namespace,
                &upstream.id,
            );
            let std::collections::hash_map::Entry::Vacant(slot) = new_upstreams.entry(key) else {
                continue;
            };
            let mut carried = upstream.clone();
            if let Some(balancer) = new_balancers.get(slot.key()) {
                let live = balancer.targets.iter().map(|target| &**target);
                if !live.clone().eq(&carried.targets) {
                    carried.targets = live.cloned().collect();
                }
            }
            slot.insert(Arc::new(carried));
        }

        // Single atomic swap
        Arc::new(LoadBalancerCacheInner {
            balancers: new_balancers,
            upstreams: new_upstreams,
        })
    }

    pub fn apply_delta(
        &self,
        full_new_config: &GatewayConfig,
        added: &[Upstream],
        removed_ids: &[crate::config::db_backend::NamespacedResourceId],
        modified: &[Upstream],
    ) {
        let current = self.inner.load_full();
        let inner =
            Self::build_delta_inner(&current, full_new_config, added, removed_ids, modified);
        self.store_inner(inner);
    }

    /// O(1) lookup of an upstream by namespace-qualified identity from the
    /// pre-built index.
    pub fn get_upstream(&self, namespace: &str, upstream_id: &str) -> Option<Arc<Upstream>> {
        let inner = self.inner.load();
        Self::get_upstream_from(&inner, namespace, upstream_id)
    }

    /// Update the targets for a single upstream (used by service discovery).
    ///
    /// Creates a new `LoadBalancer` instance with the provided targets and
    /// swaps it in atomically. Other upstreams keep their existing instances
    /// with preserved round-robin counters and connection counts.
    ///
    /// Within the updated upstream, every target whose `host:port` is in both
    /// the old and the new target set keeps its live active-connection count,
    /// latency EWMA, and latency sample count: the new balancer shares the old
    /// balancer's per-target counters ([`TargetRuntimeState`]), so connections
    /// opened through the old balancer are still counted and release the same
    /// counter when they close. Removed targets' state is dropped with the old
    /// balancer; a target that is later re-added starts from a clean slate. Round-robin
    /// counters, WRR schedules, and hash rings are rebuilt for the new set.
    pub fn update_targets(
        &self,
        namespace: &str,
        upstream_id: &str,
        new_targets: Vec<UpstreamTarget>,
        algorithm: LoadBalancerAlgorithm,
        hash_on: Option<String>,
    ) {
        let current = self.inner.load_full();
        self.store_inner(Self::build_update_targets_inner(
            &current,
            namespace,
            upstream_id,
            new_targets,
            algorithm,
            hash_on,
        ));
    }

    pub(crate) fn build_update_targets_inner(
        current: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        new_targets: Vec<UpstreamTarget>,
        algorithm: LoadBalancerAlgorithm,
        hash_on: Option<String>,
    ) -> Arc<LoadBalancerCacheInner> {
        let key = crate::config::db_backend::namespaced_runtime_key(namespace, upstream_id);
        let Some(existing_upstream) = current.upstreams.get(&key) else {
            return Arc::new(LoadBalancerCacheInner {
                balancers: current.balancers.clone(),
                upstreams: current.upstreams.clone(),
            });
        };

        // Clone-and-patch both maps, then swap as a single unit
        let mut new_balancers = current.balancers.clone();
        let balancer = Self::build_balancer_with_targets(
            &key,
            existing_upstream,
            &new_targets,
            algorithm,
            hash_on,
            // Discovery changed the targets, not the configuration.
            current
                .balancers
                .get(&key)
                .map_or_else(next_pool_revision, |balancer| balancer.pool_revision),
            current.balancers.get(&key).map(Arc::as_ref),
        );
        new_balancers.insert(key.clone(), balancer);

        let mut new_upstreams = current.upstreams.clone();
        let mut updated = (**existing_upstream).clone();
        updated.targets = new_targets;
        new_upstreams.insert(key, Arc::new(updated));

        Arc::new(LoadBalancerCacheInner {
            balancers: new_balancers,
            upstreams: new_upstreams,
        })
    }

    /// Load the balancers map once and return a guard for multiple lookups.
    ///
    /// Pass the guard to the `*_from` accessors (for example
    /// [`Self::get_hash_on_strategy_from`] and [`Self::select_target_from`]) so
    /// one request pays for one `ArcSwap::load()`.
    #[inline]
    pub fn load(&self) -> arc_swap::Guard<Arc<LoadBalancerCacheInner>> {
        self.inner.load()
    }

    /// Get the hash-on strategy from a pre-loaded snapshot.
    #[inline]
    pub fn get_hash_on_strategy_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
    ) -> HashOnStrategy {
        snapshot
            .balancer(namespace, upstream_id)
            .map(|b| b.hash_on_strategy.clone())
            .unwrap_or(HashOnStrategy::Ip)
    }

    /// Get the pre-parsed hash-on strategy for the effective selection lane.
    /// Precedence matches target selection: per-port override, then subset,
    /// then upstream.
    #[inline]
    pub fn get_hash_on_strategy_for_selection_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        port: Option<u16>,
        subset_name: Option<&str>,
    ) -> HashOnStrategy {
        snapshot
            .balancer(namespace, upstream_id)
            .map(|b| b.hash_on_strategy_for_selection(port, subset_name))
            .unwrap_or(HashOnStrategy::Ip)
    }

    /// Return the pre-computed port override that covers every target in an
    /// upstream, if one exists. This keeps initial request dispatch O(1) for
    /// large service-discovery upstreams.
    #[inline]
    pub fn initial_dispatch_port_override_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
    ) -> u16 {
        snapshot
            .balancer(namespace, upstream_id)
            .map(|b| b.initial_dispatch_port_override)
            .unwrap_or(0)
    }

    /// Returns true when the precomputed load balancer has an actual per-port
    /// state lane for `port`. `Proxy.dispatch_port_overrides` may still contain
    /// phantom ports from config/service-discovery churn; callers should not use
    /// port-scoped policy unless this says the balancer can also select on it.
    #[inline]
    pub fn has_port_override_state_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        port: u16,
    ) -> bool {
        snapshot
            .balancer(namespace, upstream_id)
            .is_some_and(|b| b.has_port_override_state(port))
    }

    #[inline]
    pub fn get_upstream_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
    ) -> Option<Arc<Upstream>> {
        snapshot.upstream(namespace, upstream_id).cloned()
    }

    /// Select a target from a pre-loaded snapshot.
    #[inline]
    pub fn select_target_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select(ctx_key, health)
    }

    /// Select a target from a port-specific load balancer state.
    #[inline]
    pub fn select_target_for_port_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_for_port(ctx_key, port, health)
    }

    /// Select a target whose literal address shares `destination`'s IP family.
    ///
    /// Family is a hard eligibility scope (like port or subset), applied *inside*
    /// ordinary health, locality, weight, and algorithm selection. Hostnames stay
    /// eligible here; DNS filters them later. `None` means no same-family backend
    /// exists — callers must fail closed rather than crossing families.
    #[inline]
    pub fn select_target_matching_family_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        health: Option<&HealthContext<'_>>,
        destination: IpAddr,
    ) -> Option<TargetSelection> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_matching_family(ctx_key, health, destination)
    }

    /// Port-lane variant of [`Self::select_target_matching_family_from`].
    #[inline]
    pub fn select_target_for_port_matching_family_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        health: Option<&HealthContext<'_>>,
        destination: IpAddr,
    ) -> Option<TargetSelection> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_for_port_matching_family(ctx_key, port, health, destination)
    }

    /// Select a target from a named subset within an upstream.
    /// Unknown, empty, or fully unhealthy subsets return `None`.
    #[inline]
    pub fn select_target_subset_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        subset_name: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_from_subset(ctx_key, subset_name, health)
    }

    /// Select a target from a named subset using port-specific state.
    #[inline]
    pub fn select_target_for_port_subset_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_for_port_from_subset(ctx_key, port, subset_name, health)
    }

    /// Resolve the effective LB algorithm for `(upstream, port_override, subset)`
    /// from a snapshot, with the same precedence the `select*` family uses.
    /// Returns `None` only when the upstream id is unknown.
    #[inline]
    pub fn effective_algorithm_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        port: Option<u16>,
        subset_name: Option<&str>,
    ) -> Option<LoadBalancerAlgorithm> {
        snapshot
            .balancer(namespace, upstream_id)
            .map(|b| b.effective_algorithm(port, subset_name))
    }

    /// PASSTHROUGH selection from a snapshot: return the pool target matching
    /// the captured original destination (subset∩port-scoped, health-respecting),
    /// or `None` to signal a round-robin fallback.
    #[inline]
    pub fn select_passthrough_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        orig_dst: std::net::SocketAddr,
        port: Option<u16>,
        subset_name: Option<&str>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_passthrough(orig_dst, port, subset_name, health)
    }

    /// Gateway API session persistence from a snapshot: resolve an opaque
    /// sticky-session token to the exact target that minted it, scoped to the
    /// same `(subset ∩ port)` candidate pool and health filtering ordinary
    /// selection uses. `None` means the caller must fall back to ordinary
    /// load-balanced selection and mint a fresh binding — see
    /// [`LoadBalancer::select_sticky`].
    #[inline]
    pub fn select_sticky_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        token: &str,
        port: Option<u16>,
        subset_name: Option<&str>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_sticky(token, port, subset_name, health)
    }

    /// Snapshot view of
    /// [`LoadBalancer::configured_sticky_identity_target`]: the CONFIGURED
    /// selection identity for a dialed/served `served_target` — used by sticky
    /// cookie minting and by retry exclusion after a wildcard dial clone.
    ///
    /// Returns `served_target` unchanged when the upstream is unknown in this
    /// snapshot or has no wildcard-hosted target, which is every ordinary
    /// upstream and the whole of the pre-existing behavior.
    #[inline]
    pub fn configured_sticky_identity_target_from<'a>(
        snapshot: &'a LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        served_target: &'a UpstreamTarget,
    ) -> &'a UpstreamTarget {
        match snapshot.balancer(namespace, upstream_id) {
            Some(balancer) => balancer.configured_sticky_identity_target(served_target),
            None => served_target,
        }
    }

    pub fn select_next_target_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        exclude: &UpstreamTarget,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        Self::select_next_target_filtered_from(
            snapshot,
            namespace,
            upstream_id,
            ctx_key,
            RetryCandidateFilter::excluding(exclude),
            health,
        )
    }

    /// Retry-only eligibility-aware selection for HTTP/H3 lanes.
    ///
    /// `filter` carries the already-tried configured identity and an optional
    /// transport-eligibility predicate; both are applied while the candidate
    /// mask is built.
    pub fn select_next_target_filtered_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_filtered(ctx_key, filter, health)
    }

    /// TCP/stream connect-retry variant of [`Self::select_next_target_from`].
    ///
    /// `filter` excludes by effective `(host, dial port, policy lane)` — the only
    /// identity stream retry retains — rather than full sticky/routing identity,
    /// and can require more of a candidate.
    pub fn select_next_target_excluding_endpoint_lane_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_excluding_endpoint_lane(ctx_key, filter, health)
    }

    pub fn select_next_target_for_port_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        exclude: &UpstreamTarget,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        Self::select_next_target_for_port_filtered_from(
            snapshot,
            namespace,
            upstream_id,
            ctx_key,
            port,
            RetryCandidateFilter::excluding(exclude),
            health,
        )
    }

    /// Retry-only eligibility-aware selection on a live per-port override lane.
    pub fn select_next_target_for_port_filtered_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_filtered_for_port(ctx_key, port, filter, health)
    }

    /// TCP/stream connect-retry variant of [`Self::select_next_target_for_port_from`].
    pub fn select_next_target_for_port_excluding_endpoint_lane_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_excluding_for_port_endpoint_lane(ctx_key, port, filter, health)
    }

    pub fn select_next_target_subset_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        subset_name: &str,
        exclude: &UpstreamTarget,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        Self::select_next_target_subset_filtered_from(
            snapshot,
            namespace,
            upstream_id,
            ctx_key,
            subset_name,
            RetryCandidateFilter::excluding(exclude),
            health,
        )
    }

    /// Retry-only eligibility-aware selection inside a named subset lane.
    pub fn select_next_target_subset_filtered_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_filtered_from_subset(ctx_key, subset_name, filter, health)
    }

    /// TCP/stream connect-retry variant of [`Self::select_next_target_subset_from`].
    pub fn select_next_target_subset_excluding_endpoint_lane_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_excluding_from_subset_endpoint_lane(ctx_key, subset_name, filter, health)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_next_target_for_port_subset_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        exclude: &UpstreamTarget,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        Self::select_next_target_for_port_subset_filtered_from(
            snapshot,
            namespace,
            upstream_id,
            ctx_key,
            port,
            subset_name,
            RetryCandidateFilter::excluding(exclude),
            health,
        )
    }

    /// Retry-only eligibility-aware selection on a live per-port × subset lane.
    #[allow(clippy::too_many_arguments)]
    pub fn select_next_target_for_port_subset_filtered_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_filtered_for_port_from_subset(ctx_key, port, subset_name, filter, health)
    }

    /// TCP/stream connect-retry variant of
    /// [`Self::select_next_target_for_port_subset_from`].
    #[allow(clippy::too_many_arguments)]
    pub fn select_next_target_for_port_subset_excluding_endpoint_lane_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        let balancer = snapshot.balancer(namespace, upstream_id)?;
        balancer.select_excluding_for_port_from_subset_endpoint_lane(
            ctx_key,
            port,
            subset_name,
            filter,
            health,
        )
    }

    #[inline]
    pub fn max_ejection_percent_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
    ) -> Option<u8> {
        Self::passive_ejection_bounds_from(snapshot, namespace, upstream_id).0
    }

    #[inline]
    pub fn passive_ejection_bounds_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
    ) -> (Option<u8>, Option<u8>) {
        snapshot
            .upstream(namespace, upstream_id)
            .and_then(|u| u.health_checks.as_ref())
            .and_then(|hc| hc.passive.as_ref())
            .map(|p| (p.max_ejection_percent, p.min_health_percent))
            .unwrap_or((None, None))
    }

    /// Resolve both passive-health pool bounds (`(max_ejection_percent,
    /// min_health_percent)`) for a dispatch using the SAME wholesale tier
    /// precedence as `backend_dispatch::passive_health_for_target`:
    ///
    /// per-port override (`portLevelSettings[].outlierDetection`) > per-subset
    /// (`subsets[].trafficPolicy.outlierDetection`) > upstream-level.
    #[inline]
    pub fn passive_ejection_bounds_resolved_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        proxy: &Proxy,
        port: Option<u16>,
    ) -> (Option<u8>, Option<u8>) {
        if let Some(port) = port
            && Self::has_port_override_state_from(snapshot, namespace, upstream_id, port)
            && let Some(port_passive) = proxy
                .dispatch_port_overrides
                .as_ref()
                .and_then(|overrides| overrides.get(&port))
                .and_then(|override_config| override_config.passive_health_check.as_ref())
        {
            return (
                port_passive.max_ejection_percent,
                port_passive.min_health_percent,
            );
        }

        if let Some(subset) = proxy.upstream_subset.as_deref()
            && let Some(subset_passive) = snapshot
                .upstream(namespace, upstream_id)
                .and_then(|u| u.resolved_subset_tls.get(subset))
                .and_then(|resolved| resolved.passive_health_check.as_ref())
        {
            return (
                subset_passive.max_ejection_percent,
                subset_passive.min_health_percent,
            );
        }

        Self::passive_ejection_bounds_from(snapshot, namespace, upstream_id)
    }

    /// Resolve the passive-health `maxEjectionPercent` cap for a dispatch using
    /// the SAME tier precedence the *thresholds* use in
    /// `backend_dispatch::passive_health_for_target`:
    ///
    /// per-port override (`portLevelSettings[].outlierDetection`) > per-subset
    /// (`subsets[].trafficPolicy.outlierDetection`) > upstream-level.
    ///
    /// `port` is `Some` only when a single dispatch port is resolvable for this
    /// dispatch AND a per-port override is actually in effect for it (the caller
    /// has already confirmed via `has_effective_port_override` /
    /// `retry_port_override_dispatch_port` + `has_port_override_state_from`);
    /// pass `None` otherwise so a phantom `dispatch_port_overrides` entry
    /// without a live balancer lane is ignored.
    ///
    /// PRE-SELECTION ASYMMETRY — this cap is resolved *before* a concrete target
    /// (and therefore its port) is chosen, so the per-port tier only applies
    /// when a single dispatch port is resolvable up front: non-subset dispatch
    /// or subset dispatch on a single-port upstream (one full-coverage port via
    /// `initial_dispatch_port_override`), and explicitly port-pinned retries.
    /// For subset-routed dispatch on a *multi-port* upstream no single dispatch
    /// port exists pre-selection (`initial_dispatch_port_override` is 0), so the
    /// caller passes `None` and the **subset** cap governs the subset candidate
    /// pool (falling back to the upstream cap). This mirrors the long-standing
    /// thresholds-vs-cap asymmetry: the thresholds in `passive_health_for_target`
    /// reach a per-port overlay only because they run *per selected target*,
    /// keyed by `target.port` after selection. Resolving a per-port cap for a
    /// homogeneous single-port subset (all its endpoints on one port) is a
    /// possible future refinement; today it resolves the subset/upstream cap,
    /// matching the pre-PR behavior (which never resolved a port cap here).
    ///
    /// INVARIANT — the tiers are **wholesale**: a present overlay replaces all
    /// lower tiers *even when its own `max_ejection_percent` is `None`*. This
    /// MUST match `passive_health_for_target`'s wholesale `.or_else()` chain so
    /// the cap and the thresholds are always drawn from the SAME tier — a subset
    /// (or per-port) `outlierDetection` that omits `maxEjectionPercent` must not
    /// silently fall back to the upstream-level cap while its thresholds come
    /// from the subset, which would mix policy from two tiers.
    ///
    /// Hot-path safe: snapshot map lookups only; `snapshot.upstreams` already
    /// holds the `Arc<Upstream>`, so the subset tier borrows it without cloning.
    #[inline]
    pub fn max_ejection_percent_resolved_from(
        snapshot: &LoadBalancerCacheInner,
        namespace: &str,
        upstream_id: &str,
        proxy: &Proxy,
        port: Option<u16>,
    ) -> Option<u8> {
        Self::passive_ejection_bounds_resolved_from(snapshot, namespace, upstream_id, proxy, port).0
    }

    /// Snapshot of active connection counts per upstream for metrics. Only
    /// targets with at least one open connection are reported.
    pub fn active_connections_snapshot(&self) -> Vec<(String, Vec<(String, i64)>)> {
        let inner = self.inner.load();
        let mut result = Vec::new();
        for (upstream_id, balancer) in inner.balancers.iter() {
            let targets = balancer.open_connection_counts();
            if !targets.is_empty() {
                result.push((upstream_id.clone(), targets));
            }
        }
        result
    }

    /// Record a response latency measurement for a target (for least-latency).
    ///
    /// Updates the target's EWMA (Exponentially Weighted Moving Average) with
    /// the new sample. Latency is stored in microseconds for sub-millisecond
    /// precision without floating-point atomics.
    ///
    /// Called from one of two sources (active takes precedence):
    /// - **Active path**: `health_check.rs` after each successful probe RTT
    /// - **Passive path**: `proxy/mod.rs` after each successful non-5xx backend
    ///   response (TTFB) -- only when no active health-check probes are running
    pub fn record_latency(
        &self,
        namespace: &str,
        upstream_id: &str,
        target: &UpstreamTarget,
        latency_us: u64,
    ) {
        let inner = self.inner.load();
        if let Some(balancer) = inner.balancer(namespace, upstream_id) {
            balancer.record_latency(target, latency_us);
        }
    }

    /// Record a failed dispatch attempt for least-latency warm-up (see
    /// [`LoadBalancer::record_failed_attempt`]).
    pub fn record_failed_attempt(
        &self,
        namespace: &str,
        upstream_id: &str,
        target: &UpstreamTarget,
    ) {
        let inner = self.inner.load();
        if let Some(balancer) = inner.balancer(namespace, upstream_id) {
            balancer.record_failed_attempt(target);
        }
    }

    /// Reset the latency EWMA for a target to the current minimum among healthy
    /// targets. Called when a target recovers from unhealthy status so it gets a
    /// fair chance at traffic instead of being penalized by a stale high EWMA.
    pub fn reset_recovered_target_latency(
        &self,
        namespace: &str,
        upstream_id: &str,
        target: &UpstreamTarget,
    ) {
        let inner = self.inner.load();
        if let Some(balancer) = inner.balancer(namespace, upstream_id) {
            balancer.reset_recovered_target_latency(target);
        }
    }
}

/// Build a health-check-scoped key for a target.
///
/// Pass a namespace-qualified upstream identity (`namespace|upstream_id`) so
/// active health state cannot collide across tenants that reuse the same id.
/// Used by `LoadBalancer::target_keys` and `HealthChecker`.
pub fn target_key(upstream_id: &str, target: &UpstreamTarget) -> String {
    let mut key = String::with_capacity(upstream_id.len() + 2 + target.host.len() + 6);
    key.push_str(upstream_id);
    key.push_str("::");
    write_target_host_port_key(&mut key, target);
    key
}

/// Literal backend IPs must share `destination`'s canonical family. Hostnames
/// are admitted here so DNS can filter answers later; do not treat a hostname
/// as a family mismatch.
pub fn backend_host_matches_ip_family(host: &str, destination: IpAddr) -> bool {
    match host.parse::<IpAddr>() {
        Ok(ip) => {
            crate::util::client_identity::canonical_ip(ip).is_ipv4()
                == crate::util::client_identity::canonical_ip(destination).is_ipv4()
        }
        Err(_) => true,
    }
}

/// Domain-separation prefix for backend-bound sticky-session tokens. Bumping
/// this string invalidates every outstanding token (clients transparently
/// re-pin on their next request), so it doubles as a format version — `v3`
/// authenticates the full-target `v2` identity, which replaced a `v1` that
/// digested only the health-check `host:port` key.
const STICKY_SESSION_TOKEN_DOMAIN: &str = "ferrum-sticky-session-v3";

/// Process-local authentication key for sticky-session bindings.
///
/// Keeping the key out of the token input prevents clients from computing a
/// valid target binding from predictable route and endpoint metadata. A reload
/// in the same process retains the key; a restart or another replica naturally
/// treats the old cookie as stale and re-pins the client through normal
/// selection.
static STICKY_SESSION_TOKEN_KEY: LazyLock<Option<crate::fips::approved::HmacSha256Key>> =
    LazyLock::new(|| {
        let mut key = [0u8; 32];
        if SystemRandom::new().fill(&mut key).is_err() {
            tracing::error!(
                event = "sticky_session_auth_disabled",
                reason = "secure_random_unavailable",
                "Sticky-session token authentication disabled"
            );
            return None;
        }
        match crate::fips::approved::HmacSha256Key::new_from_slice(&key) {
            Ok(key) => Some(key),
            Err(_) => {
                tracing::error!(
                    event = "sticky_session_auth_disabled",
                    reason = "hmac_key_rejected",
                    "Sticky-session token authentication disabled"
                );
                None
            }
        }
    });

/// A sticky-session token is a lowercase hex HMAC-SHA-256 tag: 64 characters.
pub const STICKY_SESSION_TOKEN_LEN: usize = 64;

/// Derive the opaque sticky-session token that binds a client to one concrete
/// backend target.
///
/// `upstream_runtime_key` must be the namespace-qualified upstream identity
/// (`namespace|upstream_id`) — the SAME string
/// [`LoadBalancerCache`] keys its balancers by. That is what scopes a token:
/// Gateway API session persistence materializes a route-scoped upstream
/// (`gwapi-route-upstream-<ns>-<route>-<rule>`), so a token minted for one
/// route/service/namespace/policy cannot resolve inside another upstream's
/// binding index even when both front the same pod IPs.
///
/// Inside that scope the token digests the target's full STICKY IDENTITY
/// (see [`write_sticky_target_identity`]), not merely its `host:port`. One
/// route Upstream can legitimately carry the same network endpoint more than
/// once — Gateway API fans several `backendRefs` into one rule, so two entries
/// can share a pod IP and port while naming different Services, different
/// declared Service ports (`service_port_policy_key`, i.e. different
/// `dispatch_policy_port()` policy lanes), different subset tags, localities,
/// or backend path overrides. Reusing the deliberately `host:port`-only
/// health-check key ([`target_key`]) here collapsed those into one index entry
/// and silently resolved a later target's cookie onto the first one, crossing
/// Service and per-port policy semantics inside the route.
///
/// The HMAC discloses no backend address, port, credential, or secret and makes
/// a binding infeasible to forge from predictable route and endpoint metadata.
/// The authentication key is process-local: tokens survive config reloads, but
/// a restart or another replica treats them as stale and transparently re-pins
/// the client through ordinary selection. Pool and health gates remain defense
/// in depth (see [`LoadBalancer::select_sticky`]).
///
/// `target` must be a CONFIGURED target of that upstream, not a per-request
/// dial clone. Callers minting a response cookie resolve the served backend
/// through [`LoadBalancer::configured_sticky_identity_target`] first; the
/// binding index is built from the configured targets, so a token derived from
/// anything else cannot resolve.
///
/// Returns `None` when the cryptographic provider cannot initialize the
/// process-local key. Callers fail closed by building no binding and emitting
/// no cookie; the lazy initializer records one fixed diagnostic.
pub fn sticky_session_token(upstream_runtime_key: &str, target: &UpstreamTarget) -> Option<String> {
    let mut hasher = STICKY_SESSION_TOKEN_KEY.as_ref()?.begin();
    hasher.update(STICKY_SESSION_TOKEN_DOMAIN.as_bytes());
    hasher.update([0x1fu8]);
    write_sticky_target_identity(&mut hasher, upstream_runtime_key, target);
    Some(hex::encode(hasher.finalize()))
}

/// The incremental hasher the sticky-identity encoder feeds.
type StickyHasher = crate::fips::approved::HmacSha256;

/// Absorb the canonical, unambiguous encoding of a target's sticky identity.
///
/// Every field of [`UpstreamTarget`] that can change how a request is routed,
/// which policy/authorization lane governs it, which TLS material or subset
/// overlay applies, or what the target *means* is covered:
///
/// - `host` / `port` — the dial destination *as configured*. For a
///   wildcard-hosted upstream the configured `host` is the pattern
///   (`*.example.com`), not the per-request authority the proxy actually dials;
///   the mint site maps a served concretization back to its configured entry
///   first (see [`LoadBalancer::configured_sticky_identity_target`]) so both
///   sides of the index agree.
/// - `service_port_policy_key` — selects the `dispatch_policy_port()` policy
///   lane (its algorithm, `hashOn`, passive-health policy, TLS overlay) and
///   records the declared Service port that owns the target.
/// - `tags` — subset membership (`SubsetDefinition.labels`), Service identity
///   (`_ferrum_service_*`), and mesh provenance / HBONE dial facts.
/// - `locality` — locality-LB tier and cross-cluster provenance.
/// - `path` — overrides the proxy's `backend_path` for this target.
///
/// `weight` is deliberately EXCLUDED. It only sizes a target's share of
/// *unbound* selections; two targets differing solely in weight are
/// interchangeable for an already-pinned session. Including it would mean an
/// ordinary canary weight shift invalidated every outstanding cookie on the
/// route — the opposite of what session persistence promises. Transient
/// health/counter state is likewise excluded: it is not a property of the
/// target and would make the binding non-deterministic.
///
/// Determinism requirements the encoding satisfies:
///
/// - no dependence on `HashMap` iteration order — `tags` are sorted by key
///   (keys are unique in a map, so that is a total order) and prefixed with
///   their count;
/// - every variable-length field is length-prefixed and every optional field
///   carries a presence byte, so no rearrangement of contents can produce the
///   same byte stream (`host="a", path="/b"` cannot collide with
///   `host="a/b", path=None`);
/// - integers use fixed-width big-endian bytes.
///
/// Cost is paid at balancer construction (reload / discovery update) and at the
/// cold cookie-mint site, never on the per-request lookup path.
fn write_sticky_target_identity(
    hasher: &mut StickyHasher,
    upstream_runtime_key: &str,
    target: &UpstreamTarget,
) {
    absorb_identity_field(hasher, upstream_runtime_key.as_bytes());
    absorb_identity_field(hasher, target.host.as_bytes());
    hasher.update(target.port.to_be_bytes());
    // Fixed width (presence byte + 2 bytes) so `None` and `Some(0)` differ.
    match target.service_port_policy_key {
        Some(policy_port) => {
            hasher.update([1u8]);
            hasher.update(policy_port.to_be_bytes());
        }
        None => hasher.update([0u8, 0, 0]),
    }
    absorb_optional_identity_field(hasher, target.locality.as_deref());
    absorb_optional_identity_field(hasher, target.path.as_deref());
    hasher.update((target.tags.len() as u64).to_be_bytes());
    if !target.tags.is_empty() {
        let mut tags: Vec<(&str, &str)> = target
            .tags
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        tags.sort_unstable_by_key(|(key, _)| *key);
        for (key, value) in tags {
            absorb_identity_field(hasher, key.as_bytes());
            absorb_identity_field(hasher, value.as_bytes());
        }
    }
}

/// Absorb one variable-length identity field, length-prefixed so field
/// boundaries cannot be shifted between neighbours.
#[inline]
fn absorb_identity_field(hasher: &mut StickyHasher, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Absorb an optional identity field: a presence byte, then the value when set.
/// `None` and `Some("")` are therefore distinct.
#[inline]
fn absorb_optional_identity_field(hasher: &mut StickyHasher, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1u8]);
            absorb_identity_field(hasher, value.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

/// Whether two targets carry the same sticky identity — i.e. whether
/// [`sticky_session_token`] would derive the same token for both inside one
/// upstream scope.
///
/// This is the structural twin of [`write_sticky_target_identity`] and must
/// cover exactly the same field set. The encoding is injective over those
/// fields, so equality here is precisely token equality — which lets the reissue
/// decision ([`crate::proxy::backend_dispatch::sticky_cookie_reissue_target`])
/// answer "does the client already hold this backend's token?" with a structural
/// compare instead of two digests and two allocations.
///
/// `weight` is excluded on both sides for the same reason it is excluded from
/// the digest: it never changes which backend a pinned session reaches.
#[inline]
pub fn same_sticky_identity(a: &UpstreamTarget, b: &UpstreamTarget) -> bool {
    std::ptr::eq(a, b) || (a.host == b.host && same_sticky_identity_except_host(a, b))
}

/// [`same_sticky_identity`] with the dial `host` left out.
///
/// Used to reconcile a per-request CONCRETIZED clone of a wildcard target with
/// the configured entry it came from: concretization rewrites `host` and
/// nothing else, so every other identity field must still match exactly before
/// the two can be treated as one binding
/// (see [`LoadBalancer::configured_sticky_identity_target`]).
#[inline]
fn same_sticky_identity_except_host(a: &UpstreamTarget, b: &UpstreamTarget) -> bool {
    a.port == b.port
        && a.service_port_policy_key == b.service_port_policy_key
        && a.locality == b.locality
        && a.path == b.path
        && a.tags == b.tags
}

/// Cheap boundary validation for an untrusted cookie value before it is used as
/// a sticky-session token.
///
/// Bounded work: an exact length check short-circuits any oversized value
/// (a 64-byte comparison at most), then one pass over 64 ASCII bytes. Nothing
/// is allocated and nothing is logged, so a client cannot spend gateway CPU or
/// memory by sending large or high-cardinality cookie values.
#[inline]
pub fn is_sticky_session_token(value: &str) -> bool {
    value.len() == STICKY_SESSION_TOKEN_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `true` when a resolved hash-on strategy is the cookie form that mints
/// backend-bound session tokens.
#[inline]
fn strategy_mints_sticky_tokens(strategy: &HashOnStrategy) -> bool {
    matches!(strategy, HashOnStrategy::Cookie(_))
}

/// Build a plain "host:port" key for a target (no upstream scoping).
/// Used for active connection tracking, latency EWMA, and other contexts where
/// the key is already scoped to a single LoadBalancer.
pub fn target_host_port_key(target: &UpstreamTarget) -> String {
    let mut key = String::with_capacity(target.host.len() + 6);
    write_target_host_port_key(&mut key, target);
    key
}

/// Append the plain "host:port" target key into a reusable buffer.
pub(crate) fn write_target_host_port_key(buf: &mut String, target: &UpstreamTarget) {
    use std::fmt::Write;

    let _ = write!(buf, "{}:{}", target.host, target.port);
}

/// How retry selection identifies the just-tried backend to drop from the pool.
///
/// Two contracts exist because callers retain different information:
///
/// - [`RetryExcludeContract::ConfiguredStickyIdentity`] — HTTP/H3 (and the
///   shared wildcard retry helper) pass a CONFIGURED sticky/routing identity
///   after reconciling any dial clone via
///   [`LoadBalancer::configured_sticky_identity_target`]. Siblings that share a
///   network endpoint but differ by Service / subset / locality / path stay
///   distinct and remain eligible.
/// - [`RetryExcludeContract::EffectiveEndpointLane`] — TCP/stream connect-retry
///   retains only the live `(host, dial port, policy lane)` tuple. Every
///   configured entry on that effective endpoint/lane is excluded so a
///   reconstructed empty-tags exclude cannot miss a `service_port_policy_key =
///   None` target (whose `dispatch_policy_port()` equals the dial port) or
///   reselect an ambiguous same-lane sibling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetryExcludeContract {
    ConfiguredStickyIdentity,
    EffectiveEndpointLane,
}

#[inline]
fn retry_exclude_matches(
    target: &UpstreamTarget,
    exclude: &UpstreamTarget,
    contract: RetryExcludeContract,
) -> bool {
    match contract {
        RetryExcludeContract::ConfiguredStickyIdentity => same_sticky_identity(target, exclude),
        RetryExcludeContract::EffectiveEndpointLane => {
            target.host == exclude.host
                && target.port == exclude.port
                && target.dispatch_policy_port() == exclude.dispatch_policy_port()
        }
    }
}

/// Constraints a retry candidate must satisfy to stay in the candidate lane.
///
/// Carries the already-tried identity plus an optional per-candidate
/// eligibility predicate (H3 Unix refusal, issue #3620). Both are applied in
/// the SAME bounded pass that builds the candidate mask, so a transport-filtered
/// retry costs one lane scan — never one full selection per ineligible target.
///
/// The predicate is evaluated against CONFIGURED pool entries. It must therefore
/// only read fields that survive wildcard concretization (tags / port / policy
/// lane), which is exactly what transport eligibility inspects, and it must be
/// side-effect free: selection may consult it for any subset of the lane.
#[derive(Clone, Copy)]
pub struct RetryCandidateFilter<'a> {
    exclude: &'a UpstreamTarget,
    eligible: Option<&'a dyn Fn(&UpstreamTarget) -> bool>,
}

impl<'a> RetryCandidateFilter<'a> {
    /// Ordinary retry: exclude the already-tried identity, accept any survivor.
    #[inline]
    pub fn excluding(exclude: &'a UpstreamTarget) -> Self {
        Self {
            exclude,
            eligible: None,
        }
    }

    /// Retry that additionally requires `eligible` of every candidate.
    ///
    /// Fails closed: when no eligible candidate survives exclusion, selection
    /// returns `None` rather than falling back to an ineligible target.
    #[inline]
    pub fn excluding_eligible(
        exclude: &'a UpstreamTarget,
        eligible: &'a dyn Fn(&UpstreamTarget) -> bool,
    ) -> Self {
        Self {
            exclude,
            eligible: Some(eligible),
        }
    }

    /// Whether `target` is hard-ineligible under the optional predicate.
    #[inline]
    fn is_hard_ineligible(&self, target: &UpstreamTarget) -> bool {
        self.eligible.is_some_and(|eligible| !eligible(target))
    }

    /// Soft retry exclusion: the immediately prior attempt identity.
    #[inline]
    fn excludes_retry(&self, target: &UpstreamTarget, contract: RetryExcludeContract) -> bool {
        retry_exclude_matches(target, self.exclude, contract)
    }

    /// Whether `target` must be dropped from the candidate lane.
    #[inline]
    fn rejects(&self, target: &UpstreamTarget, contract: RetryExcludeContract) -> bool {
        self.excludes_retry(target, contract) || self.is_hard_ineligible(target)
    }
}

/// Derive the retry candidate mask and strict-locality scope from `scope` in one
/// bounded pass.
///
/// Soft retry exclusion is removed only from candidates; hard ineligibility is
/// removed from both candidates and strict-locality scope so fail-closed
/// fallback cannot reintroduce transport-rejected targets (issue #3620).
///
/// Retry-only and allocation-free on the bitset lane. When
/// `filter.eligible` is absent the pass matches the ordinary single-exclusion
/// retry path and `scope` is returned unchanged for locality.
#[inline]
fn split_retry_candidate_and_locality_scope_bitset(
    targets: &[Arc<UpstreamTarget>],
    filter: RetryCandidateFilter<'_>,
    contract: RetryExcludeContract,
    scope: HealthBitset,
) -> (HealthBitset, HealthBitset) {
    let mut candidate_mask = scope;
    if filter.eligible.is_none() {
        for (idx, target) in targets.iter().enumerate() {
            if filter.excludes_retry(target, contract) {
                candidate_mask.clear(idx);
            }
        }
        return (candidate_mask, scope);
    }
    let mut locality_scope = scope;
    for (idx, target) in targets.iter().enumerate() {
        if filter.rejects(target, contract) {
            candidate_mask.clear(idx);
        }
        if filter.is_hard_ineligible(target) {
            locality_scope.clear(idx);
        }
    }
    (candidate_mask, locality_scope)
}

/// Eligibility-aware Vec-lane counterpart: build candidate and hard-eligible
/// locality scope indices together in one pass (two lane vectors, no third
/// filtered scope allocation).
#[inline]
fn build_eligible_retry_candidate_and_locality_scope_indices(
    targets: &[Arc<UpstreamTarget>],
    filter: RetryCandidateFilter<'_>,
    contract: RetryExcludeContract,
    scope_indices: impl IntoIterator<Item = usize>,
) -> (Vec<usize>, Vec<usize>) {
    debug_assert!(filter.eligible.is_some());
    let mut candidates = Vec::new();
    let mut locality_scope = Vec::new();
    for idx in scope_indices {
        let target = &targets[idx];
        if !filter.rejects(target, contract) {
            candidates.push(idx);
        }
        if !filter.is_hard_ineligible(target) {
            locality_scope.push(idx);
        }
    }
    (candidates, locality_scope)
}

/// Build the pre-computed locality-LB state from an operator's
/// `UpstreamLocalityLbSetting` against the upstream's `source_locality` and
/// `source_labels`.
///
/// Returns `None` when no setting applies — the load balancer then skips
/// every locality-aware path beyond the existing priority-tier preference.
/// Returns `Some(LocalityLbState { enabled: false, .. })` when the operator
/// explicitly disabled locality LB; the request path treats that as "no
/// priority, no distribute, no failover, no failover-priority" (matches Istio
/// semantics).
///
/// Pre-computes per-target weights / failover masks / failover-priority ranks
/// once at construction so the hot path stays branch-light: distribute is a
/// candidate mask plus a weighted bucket pick, failover is one Vec index check
/// inside the existing tier preference, and failover-priority is a precomputed
/// per-target rank consulted instead of the default region/zone/subzone tiers
/// when the selection lane's active/passive health policy enables failover.
fn build_locality_lb_state(
    setting: Option<&UpstreamLocalityLbSetting>,
    source_locality: Option<&str>,
    source_labels: &HashMap<String, String>,
    targets: &[UpstreamTarget],
) -> Option<LocalityLbState> {
    let setting = setting?;
    // When the operator disabled the block we still surface the state so
    // `preferred_locality_bitset` can short-circuit priority-tier preference
    // alongside distribute / failover / failover-priority.
    if !setting.enabled {
        return Some(LocalityLbState {
            enabled: false,
            distribute_weights: None,
            distribute_groups: None,
            distribute_counter: new_selection_counters(),
            failover_target_matches: None,
            failover_priority_ranks: None,
        });
    }

    // failoverPriority replaces the default locality tiers entirely (Istio
    // mutual exclusivity with distribute/failover). Istio returns before
    // assigning priorities when the proxy/source label map is entirely empty;
    // do the same so an absent source identity cannot manufacture a P0 tier.
    // When the source map is non-empty, individual absent keys still compare as
    // empty strings, matching Istio's map lookup behavior.
    if !setting.failover_priority.is_empty() && !source_labels.is_empty() {
        let ranks =
            compute_failover_priority_ranks(&setting.failover_priority, source_labels, targets);
        return Some(LocalityLbState {
            enabled: true,
            distribute_weights: None,
            distribute_groups: None,
            distribute_counter: new_selection_counters(),
            failover_target_matches: None,
            failover_priority_ranks: Some(ranks),
        });
    }

    let source = source_locality.and_then(LocalityPreference::parse);
    let Some(source) = source else {
        // No source locality means no distribute/failover entry can match;
        // the priority-tier preference is also empty in that case. We still
        // record `enabled: true` so existing tests stay deterministic.
        return Some(LocalityLbState {
            enabled: true,
            distribute_weights: None,
            distribute_groups: None,
            distribute_counter: new_selection_counters(),
            failover_target_matches: None,
            failover_priority_ranks: None,
        });
    };

    let target_localities: Vec<Option<LocalityPreference>> = targets
        .iter()
        .map(|target| {
            target
                .locality
                .as_deref()
                .and_then(LocalityPreference::parse)
        })
        .collect();

    // distribute[]: first matching `from` wins. Each `to` entry is a
    // locality-level percentage, so split that weight across endpoints in the
    // matching locality according to their endpoint weights instead of copying
    // the full locality weight onto each endpoint. Endpoints with weight 0 stay
    // drained; an all-zero locality is treated as ineligible for distribute.
    let mut distribute_weights: Option<Vec<u64>> = None;
    let mut distribute_groups: Option<Vec<LocalityDistributeGroup>> = None;
    for entry in &setting.distribute {
        let Some(entry_from) = LocalityPreference::parse(&entry.from) else {
            continue;
        };
        if !locality_from_matches_source(&entry_from, &source) {
            continue;
        }
        let mut weights = vec![0u64; targets.len()];
        let mut total: u64 = 0;
        let mut groups = Vec::new();
        let to_entries: Vec<(LocalityPreference, u32)> = entry
            .to
            .iter()
            .filter_map(|(to_locality, to_weight)| {
                LocalityPreference::parse(to_locality).map(|to_pref| (to_pref, *to_weight))
            })
            .collect();
        let best_to_entry_by_target: Vec<Option<usize>> = target_localities
            .iter()
            .map(|target_pref| {
                let target_pref = target_pref.as_ref()?;
                let mut best = None;
                for (to_idx, (to_pref, _)) in to_entries.iter().enumerate() {
                    if !locality_match_for_distribute(to_pref, target_pref) {
                        continue;
                    }
                    let specificity = locality_distribute_specificity(to_pref);
                    if best.is_none_or(|(_, best_specificity)| specificity > best_specificity) {
                        best = Some((to_idx, specificity));
                    }
                }
                best.map(|(to_idx, _)| to_idx)
            })
            .collect();
        for (to_idx, (_, to_weight)) in to_entries.iter().enumerate() {
            let matching_targets: Vec<(usize, u64)> = target_localities
                .iter()
                .enumerate()
                .filter_map(|(idx, target_pref)| {
                    (target_pref.is_some() && best_to_entry_by_target[idx] == Some(to_idx))
                        .then_some((idx, u64::from(targets[idx].weight)))
                })
                .collect();
            if matching_targets.is_empty() {
                continue;
            }
            let scaled_weight =
                u64::from(*to_weight).saturating_mul(LOCALITY_DISTRIBUTE_WEIGHT_SCALE);
            let endpoint_weight_total: u128 = matching_targets
                .iter()
                .map(|(_, endpoint_weight)| u128::from(*endpoint_weight))
                .sum();
            let Some(endpoint_weight_total) = std::num::NonZeroU128::new(endpoint_weight_total)
            else {
                continue;
            };
            let endpoint_weight_total = endpoint_weight_total.get();
            let scaled_weight_u128 = u128::from(scaled_weight);
            let mut allocated = 0u64;
            let mut allocations = Vec::with_capacity(matching_targets.len());
            for (idx, endpoint_weight) in matching_targets {
                if endpoint_weight == 0 {
                    allocations.push((idx, 0u64, 0u128, endpoint_weight));
                    continue;
                }
                let numerator = scaled_weight_u128.saturating_mul(u128::from(endpoint_weight));
                let share = (numerator / endpoint_weight_total) as u64;
                let remainder = numerator % endpoint_weight_total;
                allocated = allocated.saturating_add(share);
                allocations.push((idx, share, remainder, endpoint_weight));
            }
            allocations.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
            let mut leftover = scaled_weight.saturating_sub(allocated);
            let mut group_indices = Vec::new();
            let mut group_total = 0u64;
            for (idx, mut share, _, endpoint_weight) in allocations {
                if endpoint_weight > 0 && leftover > 0 {
                    share = share.saturating_add(1);
                    leftover -= 1;
                }
                if share == 0 {
                    continue;
                }
                group_indices.push(idx);
                group_total = group_total.saturating_add(share);
                weights[idx] = weights[idx].saturating_add(share);
                total = total.saturating_add(share);
            }
            if group_total > 0 {
                let target_membership = membership_mask_for_indices(targets.len(), &group_indices);
                groups.push(LocalityDistributeGroup {
                    weight: group_total,
                    target_indices: group_indices,
                    target_membership,
                });
            }
        }
        // Only honour the match if at least one target was reachable;
        // otherwise an operator typo (e.g. `to` regions naming no real
        // target) would strand the upstream. Fall through to the next
        // distribute entry, or to the rest of the locality LB path.
        if total > 0 {
            distribute_weights = Some(weights);
            distribute_groups = Some(groups);
            break;
        }
    }

    // failover[]: only consulted when distribute did not match (Istio
    // semantics — distribute takes priority). First matching `from` wins.
    let mut failover_target_matches: Option<Vec<bool>> = None;
    if distribute_weights.is_none() {
        for entry in &setting.failover {
            if entry.from != source.region {
                continue;
            }
            let mut matches = vec![false; targets.len()];
            let mut any_match = false;
            for (idx, target) in targets.iter().enumerate() {
                let Some(locality) = target.locality.as_deref() else {
                    continue;
                };
                let Some(target_pref) = LocalityPreference::parse(locality) else {
                    continue;
                };
                if target_pref.region == entry.to {
                    matches[idx] = true;
                    any_match = true;
                }
            }
            if any_match {
                failover_target_matches = Some(matches);
                break;
            }
        }
    }

    Some(LocalityLbState {
        enabled: true,
        distribute_weights,
        distribute_groups,
        distribute_counter: new_selection_counters(),
        failover_target_matches,
        failover_priority_ranks: None,
    })
}

/// Precompute per-target Istio `failoverPriority` ranks.
///
/// Rank `0` is highest priority (matched all configured labels). Rank `N` is
/// lowest (matched none). Missing labels on either the source or the endpoint
/// compare as empty strings (Istio map-lookup semantics). When the first
/// configured entry is the bare label name `topology.istio.io/network` (raw
/// string equality — not the override form `key=value`) and it mismatches,
/// Istio demotes the endpoint by `N` while continuing to match the remaining
/// labels.
///
/// Expected values follow Istio's `priorityLabelOverrides`: one override map
/// (last `key=value` wins) is consulted at every position of that key,
/// including bare-key positions. Steps are therefore not value-independent.
fn compute_failover_priority_ranks(
    failover_priority: &[String],
    source_labels: &HashMap<String, String>,
    targets: &[UpstreamTarget],
) -> Vec<usize> {
    let n = failover_priority.len();
    let lowest = n;
    // Invalid residual entries must not silently match empty endpoint labels.
    // Admission rejects malformed entries; if any slip through, demote every
    // endpoint to the lowest tier instead of broadening selection.
    if failover_priority
        .iter()
        .any(|entry| parse_failover_priority_entry(entry).is_none())
    {
        return targets.iter().map(|_| lowest).collect();
    }
    // Istio: `failoverPriorities[0] == label.TopologyNetwork.Name` — raw string
    // comparison against the bare label name, so `topology.istio.io/network=…`
    // as entry 0 does not trigger the network demotion special case.
    let includes_network = failover_priority
        .first()
        .is_some_and(|entry| entry.as_str() == FAILOVER_PRIORITY_LABEL_NETWORK);

    // Build the override map first (last key=value wins), then resolve every
    // entry — bare or overridden — through that map. Matches Istio's
    // `priorityLabelOverrides` so a later `key=value` also applies at earlier
    // bare-key positions of the same key.
    let mut overridden: HashMap<&str, &str> = HashMap::with_capacity(n);
    let mut keys: Vec<&str> = Vec::with_capacity(n);
    for entry in failover_priority {
        let Some((key, override_value)) = parse_failover_priority_entry(entry) else {
            return targets.iter().map(|_| lowest).collect();
        };
        keys.push(key);
        if let Some(value) = override_value {
            overridden.insert(key, value);
        }
    }

    // Resolve (key, expected_value) once for the source so the per-target loop
    // stays allocation-free.
    let mut expected: Vec<(&str, String)> = Vec::with_capacity(n);
    for key in keys {
        let value = match overridden.get(key) {
            Some(value) => (*value).to_string(),
            None => source_labels.get(key).cloned().unwrap_or_default(),
        };
        expected.push((key, value));
    }

    targets
        .iter()
        .map(|target| {
            let mut priority = 0usize;
            let mut adjust = 0usize;
            for (j, (key, expected_value)) in expected.iter().enumerate() {
                let endpoint_value = endpoint_failover_priority_label(target, key);
                if endpoint_value == expected_value.as_str() {
                    continue;
                }
                if j == 0 && includes_network {
                    adjust = lowest;
                    continue;
                }
                priority = lowest.saturating_sub(j);
                break;
            }
            priority.saturating_add(adjust)
        })
        .collect()
}

/// Resolve an endpoint's value for a failoverPriority label key.
///
/// Prefer an explicit target tag, then derive well-known topology keys from
/// the target's `locality` string without allocating. Missing values are the
/// empty string so comparisons match Istio's absent-map-entry semantics.
fn endpoint_failover_priority_label<'a>(target: &'a UpstreamTarget, key: &str) -> &'a str {
    if let Some(value) = target.tags.get(key) {
        return value.as_str();
    }
    match key {
        FAILOVER_PRIORITY_LABEL_REGION => {
            locality_segment(target.locality.as_deref(), 0).unwrap_or("")
        }
        FAILOVER_PRIORITY_LABEL_ZONE => {
            locality_segment(target.locality.as_deref(), 1).unwrap_or("")
        }
        FAILOVER_PRIORITY_LABEL_SUBZONE => {
            locality_segment(target.locality.as_deref(), 2).unwrap_or("")
        }
        // Prefer the Istio well-known keys when stamped; fall back to the
        // mesh-internal network/cluster tags used by outbound materialization
        // so failoverPriority still resolves before topology keys land.
        FAILOVER_PRIORITY_LABEL_NETWORK => target
            .tags
            .get("mesh.network")
            .map(String::as_str)
            .unwrap_or(""),
        FAILOVER_PRIORITY_LABEL_CLUSTER => target
            .tags
            .get("mesh.cluster")
            .map(String::as_str)
            .unwrap_or(""),
        FAILOVER_PRIORITY_LABEL_HOSTNAME => "",
        _ => "",
    }
}

/// Derive one `region` / `zone` / `sub_zone` segment (index 0/1/2) from a raw
/// locality string, exactly mirroring [`LocalityPreference::parse`].
///
/// The mirror is load-bearing: the SOURCE side of a failoverPriority comparison
/// derives its `topology.kubernetes.io/*` values through
/// `merge_derived_topology_labels` → `LocalityPreference::parse`, so a segmenter
/// that disagreed here would rank an endpoint as mismatched purely because of
/// padded segments (`"us-west / us-west-1"`) or a four-segment locality (whose
/// sub-zone is `splitn(3, '/')`'s untouched remainder). An empty region makes
/// the whole locality unusable, the same way `parse` returns `None`.
#[inline]
fn locality_segment(raw: Option<&str>, index: usize) -> Option<&str> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let mut parts = raw.splitn(3, '/').map(str::trim);
    let region = parts.next()?;
    if region.is_empty() {
        return None;
    }
    if index == 0 {
        return Some(region);
    }
    parts.nth(index - 1).filter(|part| !part.is_empty())
}

/// True when `to` (a distribute key, e.g. `us-west` or `us-west/us-west-1`)
/// applies to `target` (a target locality, e.g. `us-west/us-west-1/a`).
///
/// Istio matches at every prefix component: a region-only `to` entry
/// applies to every target in that region; a `region/zone` entry applies
/// to every target in that zone; an exact `region/zone/subzone` requires
/// an exact match. Subzone is therefore optional in both directions —
/// only the components the operator declared have to align.
#[inline]
fn locality_match_for_distribute(to: &LocalityPreference, target: &LocalityPreference) -> bool {
    if to.region != "*" && to.region != target.region {
        return false;
    }
    if let Some(ref to_zone) = to.zone {
        if to_zone == "*" {
            return true;
        }
        if target.zone.as_ref() != Some(to_zone) {
            return false;
        }
        if let Some(ref to_sub) = to.sub_zone
            && to_sub != "*"
            && target.sub_zone.as_ref() != Some(to_sub)
        {
            return false;
        }
    }
    true
}

#[inline]
fn locality_distribute_specificity(to: &LocalityPreference) -> u8 {
    if to.region == "*" {
        return 0;
    }
    let Some(zone) = to.zone.as_deref() else {
        return 1;
    };
    if zone == "*" {
        return 1;
    }
    let Some(sub_zone) = to.sub_zone.as_deref() else {
        return 2;
    };
    if sub_zone == "*" { 2 } else { 3 }
}

/// True when a `distribute[].from` pattern matches the concrete source
/// locality. Region-only and region/zone values match the corresponding source
/// tier, and Istio wildcard forms such as `region/zone/*` match that tier.
#[inline]
fn locality_from_matches_source(from: &LocalityPreference, source: &LocalityPreference) -> bool {
    if from.region == "*" && from.zone.is_none() && from.sub_zone.is_none() {
        return true;
    }
    if from.region != "*" && from.region != source.region {
        return false;
    }
    let Some(from_zone) = from.zone.as_deref() else {
        return from.sub_zone.is_none();
    };
    if from_zone == "*" {
        return true;
    }
    if source.zone.as_deref() != Some(from_zone) {
        return false;
    }
    let Some(from_sub_zone) = from.sub_zone.as_deref() else {
        return true;
    };
    from_sub_zone == "*" || source.sub_zone.as_deref() == Some(from_sub_zone)
}

/// Live runtime state for one `host:port` endpoint of one upstream: its
/// active-connection count (least-connections, metrics) and its latency EWMA
/// plus sample count (least-latency).
///
/// Each [`LoadBalancer`] holds one slot per target, index-aligned with its
/// targets, so selection reads a candidate's state by index with no map
/// lookup. Targets that share a `host:port` inside one upstream (the same
/// endpoint under different Services, subsets, or policy lanes) share one
/// slot, matching the endpoint-level accounting the gateway has always used.
///
/// Slots are reference-counted so a rebuilt balancer adopts the previous
/// generation's slot for every surviving target when it is built (see
/// [`LoadBalancerCache`]). A [`TargetConnectionLease`] taken through the old
/// balancer then releases the very counter the new balancer reads, so a count
/// can neither leak nor be double-released across a rebuild.
///
/// A slot is one small heap allocation (three atomics plus the `Arc` header,
/// about 40-48 bytes) per distinct target. Slots are allocated back to back
/// when a balancer is built, so neighbouring targets' counters can share a
/// cache line. That is no worse than the per-target map entries this
/// replaced, so it is not a regression. The slot is deliberately not
/// cache-line padded, because padding would multiply the per-target memory
/// cost for every algorithm.
#[derive(Debug)]
pub struct TargetRuntimeState {
    /// Connections currently open to this endpoint. Never negative: the
    /// decrement saturates at zero.
    active_connections: AtomicI64,
    /// EWMA latency in microseconds; `LATENCY_UNSET` until the first sample.
    latency_ewma_us: AtomicU64,
    /// Latency samples recorded (least-latency warm-up accounting).
    latency_samples: AtomicU64,
}

impl TargetRuntimeState {
    fn new_slot() -> TargetStateSlot {
        Arc::new(Self {
            active_connections: AtomicI64::new(0),
            latency_ewma_us: AtomicU64::new(LATENCY_UNSET),
            latency_samples: AtomicU64::new(0),
        })
    }

    /// Connections currently open to this endpoint.
    pub fn active_connections(&self) -> i64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Latency EWMA in microseconds, or `None` before the first sample.
    pub fn latency_ewma_us(&self) -> Option<u64> {
        let ewma = self.latency_ewma_us.load(Ordering::Relaxed);
        (ewma != LATENCY_UNSET).then_some(ewma)
    }

    /// Latency samples recorded for least-latency warm-up.
    pub fn latency_sample_count(&self) -> u64 {
        self.latency_samples.load(Ordering::Relaxed)
    }

    /// Raw EWMA for selection: [`LATENCY_UNSET`] (the worst score) until the
    /// first sample.
    #[inline]
    fn latency_ewma_raw(&self) -> u64 {
        self.latency_ewma_us.load(Ordering::Relaxed)
    }

    #[inline]
    fn open_connection(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    /// Saturates at zero so an unmatched release can never drive the shared
    /// counter negative.
    #[inline]
    fn close_connection(&self) {
        let count = &self.active_connections;
        let _ = count.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            if v > 0 { Some(v - 1) } else { None }
        });
    }
}

type TargetStateSlot = Arc<TargetRuntimeState>;

/// One open connection counted against a target's [`TargetRuntimeState`],
/// released exactly once when the lease drops.
///
/// Taken with [`LoadBalancer::lease_connection`]. The lease holds the target's
/// slot itself, not the balancer, so the release always lands on the counter
/// the start incremented: on every exit path (early return, `?`, panic
/// unwind, task cancellation), and across any number of balancer rebuilds in
/// between. Prefer it to paired
/// [`LoadBalancer::record_connection_start`] /
/// [`LoadBalancer::record_connection_end`] calls, which leak a count whenever
/// a path skips the end.
#[derive(Debug)]
#[must_use = "dropping the lease immediately releases the connection count"]
pub struct TargetConnectionLease {
    state: TargetStateSlot,
}

impl Drop for TargetConnectionLease {
    fn drop(&mut self) {
        self.state.close_connection();
    }
}

/// Per-upstream load balancer with algorithm-specific state.
pub struct LoadBalancer {
    targets: Vec<Arc<UpstreamTarget>>,
    /// Pre-computed "upstream_id::host:port" keys for each target, matching the
    /// format used by `HealthChecker.unhealthy_targets` for O(1) health filtering.
    target_keys: Vec<String>,
    /// Pre-computed "host:port" keys (no upstream scope), index-aligned with
    /// `targets`. They identify a target's [`TargetRuntimeState`] slot (and
    /// hash-ring placement) within this upstream.
    host_port_keys: Vec<String>,
    /// Live per-target runtime state, index-aligned with `targets`. Targets
    /// with the same `host:port` share one slot. See [`TargetRuntimeState`].
    target_state: Vec<TargetStateSlot>,
    /// Pre-computed locality tier rank per target with respect to the
    /// upstream's `source_locality`. Each value is one of `0` (exact match),
    /// `1` (same zone), `2` (same region), or `3` (no preference). Index-
    /// aligned with `targets` when populated. Empty `Vec` when no source
    /// locality is set — the hot path then skips locality filtering entirely.
    ///
    /// Computed at construction so the request path is an O(1) array index
    /// instead of three `String` comparisons through `LocalityPreference`.
    /// The source `LocalityPreference` itself is not stored on the balancer
    /// (it is dropped after construction); diagnostic callers can read it
    /// from `LoadBalancerCacheInner.upstreams[id].source_locality`.
    target_locality_ranks: Vec<u8>,
    /// Pre-computed RFC 2782 SRV priority per target (issue #4291), index-
    /// aligned with `targets`. `SRV_PRIORITY_NONE` marks an UNPRIORITIZED
    /// target — one that carries no `ferrum.srv.priority` tag (a static
    /// operator-authored target, or a target from a non-SRV discovery
    /// provider).
    ///
    /// Empty `Vec` means SRV tier selection is INERT for this upstream, and
    /// the request path skips it with a single `is_empty()` test. It is inert
    /// unless the upstream has at least two DISTINCT well-formed priorities:
    /// see [`build_srv_priorities`] for the exact (deliberately fail-open)
    /// admission rules.
    ///
    /// Read only by [`Self::filter_srv_priority_bitset`] /
    /// [`Self::filter_srv_priority_vec`], which run inside the shared health
    /// (candidate) filter so every selection entry point — HTTP/1.1, H2, H3,
    /// gRPC, WebSocket, TCP, UDP, subset, per-port, retry-exclusion, and the
    /// sticky-session eligibility probe — sees the same tier decision.
    srv_priorities: Vec<u32>,
    /// O(1) reverse lookup from "host:port" string to index in `targets`/`host_port_keys`.
    /// Replaces the O(n) linear scan in `find_target_index()`. Keys are the same
    /// "host:port" format as `host_port_keys`, enabling zero-allocation lookup
    /// via `write!()` into a thread-local buffer.
    target_index: HashMap<String, usize>,
    /// `0..targets.len()` materialized once for the `> MAX_BITSET_TARGETS`
    /// Vec path, which needs the unfiltered scope as a slice for strict
    /// locality fallback. Empty on the bitset path, which never reads it.
    all_indices: Vec<usize>,
    /// Snapshot of which of this balancer's targets the shared active-probe
    /// map currently ejects, keyed by that map's publication generation. See
    /// [`ActiveEligibility`] and [`Self::active_eligibility`].
    active_eligibility: ArcSwap<ActiveEligibility>,
    /// Per-proxy passive projections, one entry per [`ProxyHealthState`] that
    /// has selected through this balancer while holding passive ejections.
    /// Copy-on-write: selections take a lock-free snapshot and scan the (tiny)
    /// table by proxy id; a refresh clones the table with one entry replaced.
    /// See [`PassiveEligibility`] and [`Self::passive_eligibility`].
    passive_eligibility: ArcSwap<Vec<Arc<PassiveEligibility>>>,
    /// O(1) reverse lookup from an opaque sticky-session token to the index of
    /// the target it was minted for. This is what makes Gateway API session
    /// persistence *backend-bound*: a returning client resolves to the exact
    /// target that produced its cookie instead of re-hashing an opaque value
    /// through the consistent-hash ring (which has no reason to land on the
    /// same target).
    ///
    /// Materialized at construction — i.e. rebuilt on config reload / service
    /// discovery update alongside the hash ring — so the request path is one
    /// hash-map probe, never an O(n) target scan. Empty (and therefore free)
    /// unless some effective hash-on strategy on this upstream is `Cookie`,
    /// which is the only configuration that mints tokens.
    ///
    /// Keys come from [`sticky_session_token`], which digests the target's full
    /// sticky identity — NOT the `host:port`-only health key. Two entries that
    /// share a pod IP and port but name different Services, per-port policy
    /// lanes, subset tags, localities, or path overrides therefore keep
    /// SEPARATE bindings. Only targets identical in every identity-bearing
    /// field collapse to one entry, and because those are interchangeable the
    /// FIRST index wins deterministically across rebuilds.
    sticky_token_index: HashMap<String, usize>,
    /// `true` when at least one CONFIGURED target carries a wildcard host
    /// (`*.example.com`).
    ///
    /// Only such an upstream can serve or retry through a per-request
    /// CONCRETIZED CLONE of a configured target
    /// ([`crate::proxy::backend_dispatch::concretize_wildcard_target_for_request`]
    /// rewrites `host` to the matched request authority so the dial, DNS
    /// resolution, and SNI use the concrete name). That clone's identity is not
    /// in the configured target set (nor in `sticky_token_index`), so sticky
    /// minting and retry exclusion must map it back to its configured origin —
    /// see [`Self::configured_sticky_identity_target`]. Independent of whether
    /// the upstream mints sticky cookies: retry identity mapping needs the same
    /// flag on non-sticky algorithms.
    ///
    /// `false` for every ordinary (all-concrete) upstream, which makes that
    /// mapping a single boolean test with no scan and no allocation.
    has_wildcard_host_target: bool,
    algorithm: LoadBalancerAlgorithm,
    /// Round-robin / random / least-latency warm-up selection counters.
    /// Sharded and cache-line padded; see [`SelectionCounterShards`].
    rr_counter: SelectionCounterShards,
    /// Weighted round-robin lane state (smooth weighted round-robin).
    /// See [`WrrLaneState`] for the wait-free hot path and rebuild tradeoff.
    wrr_state: WrrLaneState,
    /// Consistent hash ring (sorted hash values -> target index). Virtual
    /// nodes are weighted per [`consistent_hash_vnode_counts`].
    hash_ring: HashRing,
    /// Precomputed stable HRW identity seeds, index-aligned with `targets`
    /// (empty when no upstream, subset, or port lane uses consistent hashing).
    /// Used by the weighted rendezvous (HRW) fallback when the bounded ring
    /// walk hits [`CONSISTENT_HASH_MAX_WALK_STEPS`] or only weight-0
    /// candidates remain.
    consistent_hash_target_seeds: Vec<u64>,
    /// Pre-parsed hash-on strategy for consistent hashing key resolution.
    pub hash_on_strategy: HashOnStrategy,
    /// Pre-computed subset → target indices mapping for O(1) subset lookup.
    /// Built at config reload from the upstream's `SubsetDefinition` list.
    /// Each entry maps a subset name to the sorted indices of targets whose
    /// `tags` are a superset of the subset's `labels`.
    subset_indices: HashMap<String, Vec<usize>>,
    /// Effective load-balancing algorithm per subset. A subset's
    /// `traffic_policy.load_balancer_algorithm` overrides the upstream's
    /// algorithm; otherwise this repeats `algorithm` for that subset.
    subset_algorithms: HashMap<String, LoadBalancerAlgorithm>,
    /// Pre-parsed hash-key strategy per subset for consistent hashing. A subset
    /// strategy overrides the upstream strategy when that subset's effective
    /// algorithm is consistent hashing; non-hash subset lanes store `Ip`.
    subset_hash_on_strategies: HashMap<String, HashOnStrategy>,
    /// Subsets with their own passive outlier-detection policy. Combined with
    /// the upstream health signal when deciding whether failoverPriority is
    /// active for a subset lane.
    subset_failover_enabled: HashSet<String>,
    /// Smooth-WRR state isolated per subset so weighted routing in one subset
    /// cannot perturb the schedule of another subset.
    subset_wrr_state: HashMap<String, WrrLaneState>,
    /// Per-subset consistent-hash rings. These avoid walking the full upstream
    /// ring when a small subset uses consistent hashing.
    subset_hash_rings: HashMap<String, HashRing>,
    /// Per-destination-port load-balancing state projected from
    /// DestinationRule `trafficPolicy.portLevelSettings[]`.
    port_overrides: HashMap<u16, PortLbState>,
    /// If every target in this upstream belongs to the same overridden
    /// destination port, initial selection can safely use that port lane before
    /// a concrete target is chosen. Zero means mixed/unknown.
    initial_dispatch_port_override: u16,
    /// Pre-computed pieces of `UpstreamLocalityLbSetting` resolved against
    /// `Upstream.source_locality`. `None` when no DR `localityLbSetting`
    /// applies — the hot path then short-circuits to the existing priority
    /// tier preference. Computed at construction so request-time work is
    /// limited to bitset masks and a small weighted bucket pick.
    locality_lb: Option<LocalityLbState>,
    /// Whether upstream-level active or passive health is configured.
    /// Istio applies failoverPriority only when failover is enabled by such a
    /// signal; per-port and per-subset signals are layered at their lanes.
    failover_enabled: bool,
    /// Strict local-first locality LB. Projected from
    /// `FERRUM_MESH_LOCALITY_LB_STRICT` onto mesh upstreams. When `true` and the
    /// upstream has no resolved source locality (`target_locality_ranks` empty),
    /// the locality filter restricts selection to LOCAL-locality targets (those
    /// not tagged with the synthetic `remote-<cluster>` locality) instead of
    /// returning the mixed local + remote pool. Falls back to the full candidate
    /// set (with a one-time warn) when no local target exists, so traffic is
    /// never black-holed. `false` (default) preserves the historical fail-open
    /// mixed-pool behavior and skips all strict-mode work on the hot path.
    locality_lb_strict: bool,
    /// One-time guard so the "strict locality LB found no local endpoints,
    /// widening to the full pool" warning is logged at most once per balancer
    /// instance instead of on every request that hits the fallback.
    locality_strict_widen_warned: AtomicBool,
    /// Per-target "is a LOCAL endpoint" mask, index-aligned with `targets`. A
    /// target is local unless it carries the explicit `mesh.remote` provenance
    /// tag (stamped at materialization from the workload's cross-cluster
    /// identity — see [`crate::modes::mesh::multicluster::MESH_REMOTE_TAG`]); the
    /// locality string is NOT consulted, so a real local region named
    /// `remote-<something>` stays local. Populated (non-empty) when
    /// `locality_lb_strict` is `true` OR `cross_cluster_failover_present` is
    /// `true`; empty otherwise so the default path pays nothing. Computed at
    /// construction so the strict hot path is an O(n) bitset build over a
    /// precomputed mask rather than per-request tag lookups.
    local_locality_mask: Vec<bool>,
    /// `true` when any target is a cross-cluster east-west GATEWAY failover
    /// target (see [`target_is_cross_cluster`]). Those are always-failover
    /// regardless of the `locality_lb_strict` opt-in, so on the no-source-locality
    /// path the balancer restricts to LOCAL endpoints (via `local_locality_mask`,
    /// which is therefore built whenever this is `true`) and only widens to the
    /// remote gateway when no local endpoint is healthy. Independent of
    /// `locality_lb_strict`, which still governs non-cross-cluster remote targets.
    cross_cluster_failover_present: bool,
    /// Identifies the configuration that decides which targets this balancer's
    /// pools can hold.
    ///
    /// Service discovery replaces a balancer to change its targets and keeps
    /// the revision, and so does a reload that rebuilds the upstream without
    /// changing its pools. Any other configuration change gets a new one. While
    /// the revision stays the same, only discovery added or removed targets.
    pub(crate) pool_revision: u64,
    departures: Departures,
    /// [`Upstream::refuses_every_connection`]. The balancer still holds the
    /// targets service discovery found, for when the upstream opens again.
    closed: bool,
}

/// Per-target state derived from `UpstreamLocalityLbSetting` so the hot
/// path doesn't re-parse / re-match localities on every selection.
#[derive(Debug)]
struct LocalityLbState {
    /// `true` when the operator left the block enabled. When `false`, the
    /// load balancer skips both distribute weighting and failover override
    /// AND the existing priority-tier preference (matches Istio semantics
    /// of `enabled: false`).
    enabled: bool,
    /// Per-target fixed-point distribute weight, index-aligned with
    /// `LoadBalancer.targets`.
    /// `None` when no `distribute[]` entry matched the source locality.
    /// Targets with weight 0 are excluded from distribute-mode candidate sets.
    distribute_weights: Option<Vec<u64>>,
    /// Locality buckets for a matching `distribute[]` entry. Runtime selection
    /// picks one bucket by the configured locality share, then runs the
    /// upstream / port / subset algorithm inside that bucket.
    distribute_groups: Option<Vec<LocalityDistributeGroup>>,
    /// Independent counters for weighted locality-bucket selection. This keeps
    /// the endpoint algorithm's own counter cadence unchanged. Sharded and
    /// cache-line padded; see [`SelectionCounterShards`].
    distribute_counter: SelectionCounterShards,
    /// Per-target failover-region match, index-aligned with `LoadBalancer.targets`.
    /// `true` when the target's locality region matches the failover `to`
    /// region for this source. `None` when no `failover[]` entry matched
    /// the source region. Consulted as a fourth tier after exact/zone/region.
    failover_target_matches: Option<Vec<bool>>,
    /// Per-target Istio `failoverPriority` rank, index-aligned with
    /// `LoadBalancer.targets`. `0` is highest priority. `None` when
    /// failoverPriority is not configured or the source-label map is empty.
    /// When present and failover is enabled for the selection lane, replaces
    /// the default region/zone/subzone `target_locality_ranks` preference.
    failover_priority_ranks: Option<Vec<usize>>,
}

#[derive(Debug)]
struct LocalityDistributeGroup {
    weight: u64,
    target_indices: Vec<usize>,
    target_membership: Vec<bool>,
}

#[derive(Debug)]
struct PortLbState {
    target_indices: Vec<usize>,
    algorithm: LoadBalancerAlgorithm,
    algorithm_overridden: bool,
    rr_counter: SelectionCounterShards,
    wrr_state: WrrLaneState,
    hash_ring: HashRing,
    hash_on_strategy: HashOnStrategy,
    hash_on_override_strategy: Option<HashOnStrategy>,
    /// Per-port projection of `UpstreamPortOverride.locality_lb_setting`.
    /// When `Some`, dispatch on this port consults the per-port locality
    /// preference before falling through to the upstream-level
    /// `LoadBalancer.locality_lb`. Pre-computed at cold path so the hot
    /// path stays branch-light.
    locality_lb: Option<LocalityLbState>,
    /// Whether this port has an applicable active or passive health signal.
    /// `failoverPriority` ranks stay inert when this is false.
    failover_enabled: bool,
}

impl LoadBalancer {
    pub fn new(
        upstream_id: &str,
        algorithm: LoadBalancerAlgorithm,
        targets: &[UpstreamTarget],
        hash_on: Option<String>,
    ) -> Self {
        Self::with_subsets(upstream_id, algorithm, targets, hash_on, None)
    }

    /// Create a new load balancer with optional subset definitions.
    /// Pre-computes subset → target index mappings at construction time
    /// so the hot path does O(1) HashMap lookup, not O(n) label matching.
    pub fn with_subsets(
        upstream_id: &str,
        algorithm: LoadBalancerAlgorithm,
        targets: &[UpstreamTarget],
        hash_on: Option<String>,
        subsets: Option<&[SubsetDefinition]>,
    ) -> Self {
        Self::with_subsets_and_port_overrides(
            upstream_id,
            algorithm,
            targets,
            hash_on,
            subsets,
            None,
            None,
            None,
            &HashMap::new(),
            None,
            false,
            None,
        )
    }

    /// Create a new load balancer with optional subset definitions and
    /// per-port override state.
    ///
    /// `previous` is the balancer currently published for the same
    /// namespace-qualified upstream, when this one replaces it. Every target
    /// whose `host:port` is also in `previous` adopts `previous`'s
    /// [`TargetRuntimeState`] slot instead of a fresh one, so its
    /// active-connection count, latency EWMA, and sample count carry over and
    /// a [`TargetConnectionLease`] taken through `previous` releases the
    /// counter this balancer reads. Targets absent from `previous` start
    /// clean. Targets `previous` had but this set drops are not referenced,
    /// so their state is freed with the last holder of `previous`; a target
    /// re-added later starts clean.
    ///
    /// Round-robin counters, WRR schedules, hash rings, and eligibility
    /// snapshots are derived from the target set and are never inherited.
    #[allow(clippy::too_many_arguments)]
    fn with_subsets_and_port_overrides(
        upstream_id: &str,
        algorithm: LoadBalancerAlgorithm,
        targets: &[UpstreamTarget],
        hash_on: Option<String>,
        subsets: Option<&[SubsetDefinition]>,
        port_overrides: Option<&HashMap<u16, UpstreamPortOverride>>,
        health_checks: Option<&HealthCheckConfig>,
        source_locality: Option<&str>,
        source_labels: &HashMap<String, String>,
        locality_lb_setting: Option<&UpstreamLocalityLbSetting>,
        locality_lb_strict: bool,
        previous: Option<&LoadBalancer>,
    ) -> Self {
        // Pre-compute host:port keys for internal use (active connections, latency, hash ring)
        let host_port_keys: Vec<String> = targets.iter().map(target_host_port_key).collect();
        // Pre-compute upstream-scoped keys for health check filtering (matches HealthChecker key format)
        let target_keys: Vec<String> = targets.iter().map(|t| target_key(upstream_id, t)).collect();
        // Pre-compute the locality tier rank for every target against the
        // source locality so the request path doesn't re-parse / re-compare
        // strings on every selection. Empty `Vec` when no source locality is
        // set so callers can cheaply skip the entire locality filter. The
        // parsed source `LocalityPreference` is dropped after construction —
        // diagnostic callers can re-parse from `Upstream.source_locality` via
        // the upstream index.
        let target_locality_ranks: Vec<u8> =
            if let Some(source) = source_locality.and_then(LocalityPreference::parse) {
                targets
                    .iter()
                    .map(|target| {
                        let Some(target_locality) = target
                            .locality
                            .as_deref()
                            .and_then(LocalityPreference::parse)
                        else {
                            return 3u8;
                        };
                        if source.exact_matches(&target_locality) {
                            0
                        } else if source.same_zone(&target_locality) {
                            1
                        } else if source.same_region(&target_locality) {
                            2
                        } else {
                            3
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };

        // RFC 2782 SRV tier metadata (issue #4291). Cold-path only: the
        // request path reads the resulting `Vec<u32>` by index. Computed
        // before the hash rings, which weight each tier separately.
        let srv_priorities = build_srv_priorities(upstream_id, targets);

        // Build consistent hash ring with virtual nodes using fx_hash_str
        // (faster than SipHash/DefaultHasher; security irrelevant for ring placement).
        let subset_uses_consistent_hashing = subsets.is_some_and(|defs| {
            defs.iter().any(|def| {
                def.traffic_policy
                    .as_ref()
                    .and_then(|policy| policy.load_balancer_algorithm)
                    == Some(LoadBalancerAlgorithm::ConsistentHashing)
            })
        });
        let hash_ring = if algorithm == LoadBalancerAlgorithm::ConsistentHashing
            || subset_uses_consistent_hashing
        {
            build_hash_ring_for_indices(&host_port_keys, targets, &srv_priorities, 0..targets.len())
        } else {
            HashRing::default()
        };

        // One live runtime-state slot per distinct "host:port"; duplicate
        // entries for the same endpoint share it. A target that survives from
        // `previous` adopts its slot directly, so no fresh slot is allocated
        // for it only to be discarded.
        let mut target_state: Vec<TargetStateSlot> = Vec::with_capacity(host_port_keys.len());
        {
            let mut slot_by_key: HashMap<&str, TargetStateSlot> =
                HashMap::with_capacity(host_port_keys.len());
            for key in &host_port_keys {
                let slot = slot_by_key.entry(key.as_str()).or_insert_with(|| {
                    previous
                        .and_then(|previous| previous.runtime_state_slot(key))
                        .unwrap_or_else(TargetRuntimeState::new_slot)
                });
                target_state.push(Arc::clone(slot));
            }
        }

        let hash_on_strategy = HashOnStrategy::parse(hash_on.as_deref());

        // Pre-compute O(1) reverse index from "host:port" → index for find_target_index()
        let target_index: HashMap<String, usize> = host_port_keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.clone(), i))
            .collect();
        let all_indices: Vec<usize> = if targets.len() > MAX_BITSET_TARGETS {
            (0..targets.len()).collect()
        } else {
            Vec::new()
        };

        // Pre-compute subset → target indices for O(1) subset routing.
        // A target belongs to a subset if its `tags` are a superset of the
        // subset's `labels` (every label key-value pair appears in tags).
        let (subset_indices, subset_algorithms, subset_hash_on_strategies, subset_failover_enabled) =
            if let Some(defs) = subsets {
                let mut indices_map = HashMap::with_capacity(defs.len());
                let mut algorithm_map = HashMap::with_capacity(defs.len());
                let mut hash_on_map = HashMap::with_capacity(defs.len());
                let mut failover_set = HashSet::with_capacity(defs.len());
                for def in defs {
                    let mut indices = Vec::new();
                    for (i, target) in targets.iter().enumerate() {
                        let matches = def
                            .labels
                            .iter()
                            .all(|(k, v)| target.tags.get(k).is_some_and(|tv| tv == v));
                        if matches {
                            indices.push(i);
                        }
                    }
                    let effective_algorithm = def
                        .traffic_policy
                        .as_ref()
                        .and_then(|policy| policy.load_balancer_algorithm)
                        .unwrap_or(algorithm);
                    let effective_hash_on =
                        if effective_algorithm == LoadBalancerAlgorithm::ConsistentHashing {
                            def.traffic_policy
                                .as_ref()
                                .and_then(|policy| policy.hash_on.as_deref())
                                .or(hash_on.as_deref())
                        } else {
                            None
                        };
                    indices_map.insert(def.name.clone(), indices);
                    algorithm_map.insert(def.name.clone(), effective_algorithm);
                    hash_on_map.insert(def.name.clone(), HashOnStrategy::parse(effective_hash_on));
                    if def
                        .traffic_policy
                        .as_ref()
                        .and_then(|policy| policy.passive_health_check.as_ref())
                        .is_some()
                    {
                        failover_set.insert(def.name.clone());
                    }
                }
                (indices_map, algorithm_map, hash_on_map, failover_set)
            } else {
                (
                    HashMap::new(),
                    HashMap::new(),
                    HashMap::new(),
                    HashSet::new(),
                )
            };

        let failover_enabled =
            health_checks.is_some_and(|checks| checks.active.is_some() || checks.passive.is_some());

        let mut subset_wrr_state = HashMap::new();
        let mut subset_hash_rings = HashMap::new();
        for (subset_name, subset_algorithm) in &subset_algorithms {
            if *subset_algorithm == LoadBalancerAlgorithm::WeightedRoundRobin {
                subset_wrr_state.insert(subset_name.clone(), WrrLaneState::new(targets.len()));
            }
            if *subset_algorithm == LoadBalancerAlgorithm::ConsistentHashing
                && let Some(indices) = subset_indices.get(subset_name)
            {
                subset_hash_rings.insert(
                    subset_name.clone(),
                    build_hash_ring_for_indices(
                        &host_port_keys,
                        targets,
                        &srv_priorities,
                        indices.iter().copied(),
                    ),
                );
            }
        }

        let mut port_states = HashMap::new();
        if let Some(overrides) = port_overrides {
            for (port, override_config) in overrides {
                let target_indices: Vec<usize> = targets
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, target)| {
                        (target.dispatch_policy_port() == *port).then_some(idx)
                    })
                    .collect();
                if target_indices.is_empty() {
                    continue;
                }
                let effective_algorithm = override_config.algorithm.unwrap_or(algorithm);
                let effective_hash_on =
                    if effective_algorithm == LoadBalancerAlgorithm::ConsistentHashing {
                        override_config.hash_on.as_deref().or(hash_on.as_deref())
                    } else {
                        None
                    };
                let hash_ring = if effective_algorithm == LoadBalancerAlgorithm::ConsistentHashing {
                    build_hash_ring_for_indices(
                        &host_port_keys,
                        targets,
                        &srv_priorities,
                        target_indices.iter().copied(),
                    )
                } else {
                    HashRing::default()
                };
                let wrr_state = if effective_algorithm == LoadBalancerAlgorithm::WeightedRoundRobin
                {
                    // Keep WRR state indexed by the full upstream target
                    // vector, even when only a subset serves this port, so
                    // bitset, subset, and Vec fallback paths can share the
                    // same target-index bookkeeping.
                    WrrLaneState::new(targets.len())
                } else {
                    WrrLaneState::inactive()
                };
                // Per-port locality LB falls back to the upstream-level setting
                // when the operator did not override it at this port. The
                // pre-compute uses the full target list so target indices stay
                // aligned with `LoadBalancer.targets`.
                let port_locality_setting = override_config
                    .locality_lb_setting
                    .as_ref()
                    .or(locality_lb_setting);
                let port_locality_lb = build_locality_lb_state(
                    port_locality_setting,
                    source_locality,
                    source_labels,
                    targets,
                );
                port_states.insert(
                    *port,
                    PortLbState {
                        target_indices,
                        algorithm: effective_algorithm,
                        algorithm_overridden: override_config.algorithm.is_some(),
                        rr_counter: new_selection_counters(),
                        wrr_state,
                        hash_ring,
                        hash_on_strategy: HashOnStrategy::parse(effective_hash_on),
                        hash_on_override_strategy: override_config
                            .hash_on
                            .as_deref()
                            .map(|hash_on| HashOnStrategy::parse(Some(hash_on))),
                        locality_lb: port_locality_lb,
                        failover_enabled: failover_enabled
                            || override_config.passive_health_check.is_some(),
                    },
                );
            }
        }
        let mut initial_dispatch_port_override = 0;
        let mut full_coverage_port_count = 0usize;
        for (&port, state) in &port_states {
            if !targets.is_empty() && state.target_indices.len() == targets.len() {
                full_coverage_port_count += 1;
                initial_dispatch_port_override = if full_coverage_port_count == 1 {
                    port
                } else {
                    0
                };
            }
        }
        debug_assert!(
            full_coverage_port_count <= 1,
            "at most one destination port can cover every target in one upstream"
        );

        // Materialize the sticky-session binding index only when this upstream
        // can actually mint tokens — i.e. some effective hash-on strategy
        // (upstream, subset, or per-port lane) is `Cookie`. Every other
        // upstream keeps an empty map and pays nothing at reload or at request
        // time. The index is built through the SAME public
        // `sticky_session_token` the response cookie mint site calls, so read
        // side and write side cannot drift. Only targets identical in every
        // identity-bearing field share a token; `or_insert` keeps the first
        // index for those, which is stable because they are interchangeable.
        let mut mints_sticky_tokens = strategy_mints_sticky_tokens(&hash_on_strategy);
        for strategy in subset_hash_on_strategies.values() {
            mints_sticky_tokens |= strategy_mints_sticky_tokens(strategy);
        }
        for state in port_states.values() {
            mints_sticky_tokens |= strategy_mints_sticky_tokens(&state.hash_on_strategy);
            if let Some(ref overridden) = state.hash_on_override_strategy {
                mints_sticky_tokens |= strategy_mints_sticky_tokens(overridden);
            }
        }
        let mut sticky_token_index: HashMap<String, usize> = HashMap::new();
        if mints_sticky_tokens {
            sticky_token_index.reserve(targets.len());
            for (i, target) in targets.iter().enumerate() {
                if let Some(token) = sticky_session_token(upstream_id, target) {
                    sticky_token_index.entry(token).or_insert(i);
                }
            }
        }
        // A wildcard-hosted target is dialed through a per-request concretized
        // clone, so its served/tried identity has to be mapped back to this
        // configured entry for sticky minting AND for retry exclusion. Recorded
        // once here — independent of whether the upstream mints sticky cookies —
        // so every all-concrete upstream skips that mapping outright while
        // non-sticky wildcard upstreams still get correct retry identity mapping.
        let has_wildcard_host_target = targets.iter().any(|target| target.host.starts_with("*."));

        // Pre-compute per-target distribute weights and failover-region matches
        // against the source locality so the request path stays branch-light.
        // `enabled: false` disables every locality-aware path; `distribute`
        // and `failover` are mutually exclusive at evaluation time so the
        // pre-compute below is allowed to populate one, the other, or neither.
        let locality_lb =
            build_locality_lb_state(locality_lb_setting, source_locality, source_labels, targets);

        // Strict local-first locality LB: precompute which targets are LOCAL so
        // the request path can restrict to them when no source locality
        // resolves, without re-checking provenance per request. A target is
        // local unless it carries the explicit `mesh.remote` provenance tag
        // (stamped at materialization from the workload's cross-cluster
        // identity). Only built when strict mode is enabled so the default path
        // allocates nothing.
        // Cross-cluster east-west gateway targets are always-failover (see
        // `target_is_cross_cluster`): when present, enforce local-first even with
        // `locality_lb_strict` at its default `false`, so the local mask must be
        // built.
        let cross_cluster_failover_present = targets.iter().any(target_is_cross_cluster);
        let local_locality_mask: Vec<bool> = if locality_lb_strict || cross_cluster_failover_present
        {
            targets.iter().map(target_is_local).collect()
        } else {
            Vec::new()
        };

        let consistent_hash_target_seeds = if !hash_ring.is_empty()
            || subset_hash_rings.values().any(|ring| !ring.is_empty())
            || port_states
                .values()
                .any(|state| !state.hash_ring.is_empty())
        {
            build_consistent_hash_target_seeds(&host_port_keys)
        } else {
            Vec::new()
        };

        Self {
            targets: targets.iter().cloned().map(Arc::new).collect(),
            target_keys,
            host_port_keys,
            target_state,
            target_locality_ranks,
            srv_priorities,
            target_index,
            all_indices,
            active_eligibility: ArcSwap::from_pointee(ActiveEligibility::unset()),
            passive_eligibility: ArcSwap::from_pointee(Vec::new()),
            sticky_token_index,
            has_wildcard_host_target,
            algorithm,
            rr_counter: new_selection_counters(),
            wrr_state: if algorithm == LoadBalancerAlgorithm::WeightedRoundRobin {
                WrrLaneState::new(targets.len())
            } else {
                WrrLaneState::inactive()
            },
            hash_ring,
            consistent_hash_target_seeds,
            hash_on_strategy,
            subset_indices,
            subset_algorithms,
            subset_hash_on_strategies,
            subset_failover_enabled,
            subset_wrr_state,
            subset_hash_rings,
            port_overrides: port_states,
            initial_dispatch_port_override,
            locality_lb,
            failover_enabled,
            locality_lb_strict,
            locality_strict_widen_warned: AtomicBool::new(false),
            local_locality_mask,
            cross_cluster_failover_present,
            // The cache assigns it in `build_balancer_with_targets`.
            pool_revision: 0,
            departures: Departures::default(),
            closed: false,
        }
    }

    /// Number of points on the upstream-level consistent-hash ring (`0` when
    /// the upstream does not use consistent hashing). Read-only test
    /// introspection; never called on the request path.
    #[doc(hidden)]
    pub fn consistent_hash_ring_len_for_tests(&self) -> usize {
        self.hash_ring.len()
    }

    /// Number of upstream-level consistent-hash ring points owned by the
    /// target at `target_index`. Read-only test introspection.
    #[doc(hidden)]
    pub fn consistent_hash_target_points_for_tests(&self, target_index: usize) -> usize {
        self.hash_ring
            .iter()
            .filter(|&&(_, idx)| idx == target_index)
            .count()
    }

    /// The runtime-state slot this balancer holds for the `host:port` `key`,
    /// shared with a replacement balancer built over this one.
    fn runtime_state_slot(&self, key: &str) -> Option<TargetStateSlot> {
        let &idx = self.target_index.get(key)?;
        Some(Arc::clone(&self.target_state[idx]))
    }

    /// Live runtime state for `target`, matched by `host:port`. `None` when
    /// the target is not in this balancer.
    pub fn target_runtime_state(&self, target: &UpstreamTarget) -> Option<&TargetRuntimeState> {
        let idx = self.find_target_index(target)?;
        Some(&*self.target_state[idx])
    }

    /// Each distinct `host:port` once, with its runtime state. Duplicate
    /// `host:port` entries share one slot and are reported once.
    fn distinct_target_states(&self) -> impl Iterator<Item = (&str, &TargetRuntimeState)> {
        self.host_port_keys
            .iter()
            .enumerate()
            .filter(|(idx, key)| self.target_index.get(key.as_str()) == Some(idx))
            .map(|(idx, key)| (key.as_str(), &*self.target_state[idx]))
    }

    /// Active-connection count per distinct `host:port` target, including
    /// targets with no open connection. Cold path (metrics / diagnostics).
    pub fn active_connection_counts(&self) -> Vec<(String, i64)> {
        self.distinct_target_states()
            .map(|(key, state)| (key.to_owned(), state.active_connections()))
            .collect()
    }

    /// Like [`Self::active_connection_counts`], but only targets with at
    /// least one open connection; idle targets' keys are never cloned.
    fn open_connection_counts(&self) -> Vec<(String, i64)> {
        self.distinct_target_states()
            .filter_map(|(key, state)| {
                let count = state.active_connections();
                (count > 0).then(|| (key.to_owned(), count))
            })
            .collect()
    }

    /// Record a latency sample for a target, updating the EWMA.
    ///
    /// Uses fixed-point arithmetic (scale factor 1000) to avoid floating-point
    /// operations in the hot path. The EWMA formula is:
    ///
    ///   ewma = alpha * new_sample + (1 - alpha) * old_ewma
    ///
    /// With alpha = 0.3 (DEFAULT_EWMA_ALPHA_FP = 300), recent measurements
    /// account for ~30% of the EWMA, providing a good balance between
    /// responsiveness and stability.
    ///
    /// The first sample for a target sets the EWMA directly (no smoothing).
    pub fn record_latency(&self, target: &UpstreamTarget, latency_us: u64) {
        let Some(idx) = self.find_target_index(target) else {
            return;
        };
        let state = &self.target_state[idx];

        // Update sample count
        state.latency_samples.fetch_add(1, Ordering::Relaxed);

        // Update EWMA using compare-and-swap loop for lock-free concurrent updates.
        // The CAS loop is bounded — contention only occurs when two latency
        // recordings for the same target happen simultaneously, which is rare.
        let ewma = &state.latency_ewma_us;
        loop {
            let current = ewma.load(Ordering::Relaxed);
            let new_ewma = if current == LATENCY_UNSET {
                // First sample — seed the EWMA directly
                latency_us
            } else {
                // EWMA = alpha * sample + (1 - alpha) * current
                // Using fixed-point: (alpha_fp * sample + (SCALE - alpha_fp) * current) / SCALE
                // Use saturating_mul to prevent overflow with extreme latency values.
                let alpha = DEFAULT_EWMA_ALPHA_FP;
                (alpha
                    .saturating_mul(latency_us)
                    .saturating_add((EWMA_SCALE - alpha).saturating_mul(current)))
                    / EWMA_SCALE
            };
            if ewma
                .compare_exchange_weak(current, new_ewma, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
    }

    /// Record a failed dispatch attempt for least-latency warm-up accounting.
    ///
    /// Failed attempts (connection errors / 5xx) never previously counted toward
    /// the latency sample count, so a persistently failing target stayed forever
    /// in the biased warm-up state. A synthetic penalty sample both exits
    /// warm-up and keeps the EWMA from looking artificially fast.
    pub fn record_failed_attempt(&self, target: &UpstreamTarget) {
        self.record_latency(target, LATENCY_FAILURE_PENALTY_US);
    }

    /// Count one open connection to `target` until the returned lease drops.
    /// `None` when the target is not in this balancer.
    ///
    /// This is how the proxy paths account connections (through
    /// `proxy::LoadBalancerConnectionGuard`): the release cannot be skipped
    /// by an early return, and it always lands on the slot the start
    /// incremented, even after the balancer is rebuilt.
    pub fn lease_connection(&self, target: &UpstreamTarget) -> Option<TargetConnectionLease> {
        let idx = self.find_target_index(target)?;
        let state = Arc::clone(&self.target_state[idx]);
        state.open_connection();
        Some(TargetConnectionLease { state })
    }

    /// Count one open connection to `target`.
    ///
    /// Each call must be matched by exactly one
    /// [`Self::record_connection_end`] on this same balancer, on every exit
    /// path. Surviving targets keep their count across rebuilds, so a missed
    /// end is never reset and the target stays disfavoured by
    /// least-connections. Prefer [`Self::lease_connection`].
    pub fn record_connection_start(&self, target: &UpstreamTarget) {
        if let Some(idx) = self.find_target_index(target) {
            self.target_state[idx].open_connection();
        }
    }

    /// Release one connection counted by [`Self::record_connection_start`].
    /// Saturates at zero, so an unmatched release never drives the count
    /// negative.
    pub fn record_connection_end(&self, target: &UpstreamTarget) {
        if let Some(idx) = self.find_target_index(target) {
            self.target_state[idx].close_connection();
        }
    }

    /// Reset a recovered target's EWMA to the current minimum among all targets
    /// so it gets a fair chance at traffic after recovering from unhealthy status.
    ///
    /// Without this, a target that was slow before going unhealthy would retain
    /// its high EWMA and never receive traffic even after recovery.
    ///
    /// The sample count is set to `LATENCY_WARMUP_THRESHOLD` so the recovered
    /// target immediately participates in latency-based selection rather than
    /// forcing the entire upstream back into round-robin warm-up mode.
    ///
    /// On a balancer whose own algorithm is not least-latency, a target with
    /// no latency sample yet is left untouched, so an unsampled target is
    /// never marked warm.
    pub fn reset_recovered_target_latency(&self, target: &UpstreamTarget) {
        let Some(idx) = self.find_target_index(target) else {
            return;
        };
        // WRR schedules are pure functions of healthy-set fingerprint + immutable
        // weights on this balancer generation. Recovery either changes the
        // fingerprint (cold miss) or restores a still-valid cached schedule —
        // no invalidate flag is required (and a boolean would race publishers).
        let state = &self.target_state[idx];
        if self.algorithm != LoadBalancerAlgorithm::LeastLatency
            && state.latency_samples.load(Ordering::Relaxed) == 0
        {
            return;
        }

        // Find minimum EWMA among all targets (excluding unset)
        let min_ewma = self
            .target_state
            .iter()
            .map(|slot| slot.latency_ewma_us.load(Ordering::Relaxed))
            .filter(|&v| v != LATENCY_UNSET)
            .min()
            .unwrap_or(LATENCY_UNSET);

        state.latency_ewma_us.store(min_ewma, Ordering::Relaxed);
        // Set sample count to the warm-up threshold so this target immediately
        // participates in latency-based selection. Setting to 0 would force the
        // entire upstream back into round-robin warm-up, disrupting routing for
        // other targets that already have good latency data.
        state
            .latency_samples
            .store(LATENCY_WARMUP_THRESHOLD, Ordering::Relaxed);
    }

    /// Parent WRR lane counters: `(schedule_publishes, allocation_free_miss_fallbacks)`.
    ///
    /// Intended for diagnostics and deterministic unit coverage of cache-miss
    /// amortization. Neither counter is touched on the steady-state cache-hit path.
    pub fn wrr_parent_schedule_counters(&self) -> (u64, u64) {
        self.wrr_state.schedule_counters()
    }

    /// Snapshot parent selection-counter shard phases (init offsets + any advances).
    ///
    /// Crate-private test seam (routed through `_test_support`): lets coverage
    /// assert distinct construction-time phases without depending on OS thread →
    /// shard assignment.
    pub(crate) fn selection_counter_phases_for_test(&self) -> [u64; 16] {
        std::array::from_fn(|i| self.rr_counter[i].load(Ordering::Relaxed))
    }

    /// One RoundRobin pick driven by an explicit counter shard.
    ///
    /// Crate-private test seam (routed through `_test_support`): bypasses
    /// [`wrr_counter_shard`] so first-wave correlation across shards is asserted
    /// without barriers or scheduling. See
    /// [`Self::selection_counter_phases_for_test`] for the bin-target dead-code note.
    #[allow(dead_code)]
    pub(crate) fn select_round_robin_from_shard_for_test(
        &self,
        shard: usize,
    ) -> Option<Arc<UpstreamTarget>> {
        if self.targets.is_empty() {
            return None;
        }
        let ticket =
            self.rr_counter[shard & (WRR_COUNTER_SHARDS - 1)].fetch_add(1, Ordering::Relaxed);
        Some(Arc::clone(
            &self.targets[(ticket as usize) % self.targets.len()],
        ))
    }

    /// One Random pick driven by an explicit counter shard (same golden-ratio
    /// mapping as the production Random path).
    ///
    /// Crate-private test seam: see [`Self::select_round_robin_from_shard_for_test`].
    #[allow(dead_code)]
    pub(crate) fn select_random_from_shard_for_test(
        &self,
        shard: usize,
    ) -> Option<Arc<UpstreamTarget>> {
        if self.targets.is_empty() {
            return None;
        }
        let ticket =
            self.rr_counter[shard & (WRR_COUNTER_SHARDS - 1)].fetch_add(1, Ordering::Relaxed);
        let hash = golden_ratio_hash(ticket) as usize;
        Some(Arc::clone(&self.targets[hash % self.targets.len()]))
    }

    /// First-wave locality-distribute bucket moduli across shards for `total`.
    ///
    /// Crate-private test seam (routed through `_test_support`): peeks each
    /// distribute-counter phase and applies the same
    /// `golden_ratio_hash(raw) % total` mapping as [`Self::distribute_pick`].
    /// See [`Self::selection_counter_phases_for_test`] for the bin-target
    /// dead-code note.
    #[allow(dead_code)]
    pub(crate) fn distribute_first_wave_bucket_mods_for_test(
        &self,
        total: u64,
    ) -> Option<Vec<u64>> {
        if total == 0 {
            return None;
        }
        let state = self.locality_lb.as_ref()?;
        Some(
            (0..WRR_COUNTER_SHARDS)
                .map(|i| {
                    let raw = state.distribute_counter[i].load(Ordering::Relaxed);
                    golden_ratio_hash(raw) % total
                })
                .collect(),
        )
    }

    /// Find a target's index (and so its [`TargetRuntimeState`] slot) by
    /// `host:port` via O(1) HashMap lookup.
    ///
    /// Uses a thread-local buffer to construct the lookup key without allocation.
    #[inline]
    fn find_target_index(&self, target: &UpstreamTarget) -> Option<usize> {
        thread_local! {
            static TARGET_KEY_BUF: std::cell::RefCell<String> =
                std::cell::RefCell::new(String::with_capacity(64));
        }
        TARGET_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            write_target_host_port_key(&mut buf, target);
            self.target_index.get(buf.as_str()).copied()
        })
    }

    /// RFC 2782 priority-tier filter for the bitset path (issue #4291).
    ///
    /// Given the HEALTHY candidate set for a pool, keep only:
    ///
    /// * every healthy target in the BEST (numerically smallest) priority tier
    ///   that still has at least one healthy member in this pool, and
    /// * every healthy UNPRIORITIZED target (`SRV_PRIORITY_NONE`).
    ///
    /// That is the whole contract, and each clause is load-bearing:
    ///
    /// * **No mixing.** A healthy DR tier is never selected alongside a healthy
    ///   primary tier — RFC 2782 says the client contacts "the target host with
    ///   the lowest-numbered priority it can reach", not a blend.
    /// * **Real failover.** The next tier becomes eligible the moment no target
    ///   in ANY lower tier is healthy, and stops being eligible again as soon as
    ///   one recovers, because the best tier is recomputed per selection from
    ///   live health rather than latched.
    /// * **Static targets keep their semantics.** Operator-authored static
    ///   targets and targets from other discovery providers carry no SRV tier.
    ///   Demoting them behind a DNS SRV tier would silently withdraw
    ///   explicitly-configured capacity, so they are unioned into every tier.
    ///   `merge_targets` already lets a static entry shadow a discovered one on
    ///   the same `host:port`, and a shadowed entry is unprioritized, hence
    ///   always eligible — the two rules agree.
    /// * **Never empties the pool.** The best tier is only chosen when it has a
    ///   healthy member, and when NO prioritized target is healthy the input is
    ///   returned unchanged (which at that point contains only unprioritized
    ///   targets, or is itself empty).
    ///
    /// Cost when inert (`srv_priorities` empty — every non-DNS-SD upstream):
    /// one branch. Cost when active: two passes over a stack `u128`, no
    /// allocation, no locks, no `String` work.
    ///
    /// This runs INSIDE the shared health filter, so it is applied before —
    /// and cannot be bypassed by — any locality-LB path: `enabled: false`,
    /// `distribute`, `failoverPriority`, a missing source locality, and strict
    /// mode all operate on the already tier-selected candidate set. It is a
    /// separate, additive mechanism, not an overload of Istio locality tiers.
    ///
    /// It deliberately does NOT apply to the all-unhealthy degraded fallbacks
    /// (`HealthBitset::all(...)` in `select`, and strict mode's fail-closed
    /// widening to unhealthy local endpoints). Once nothing is healthy there is
    /// no reachable tier to prefer, and narrowing the last-resort pool would
    /// shrink availability rather than direct it.
    #[inline]
    fn filter_srv_priority_bitset(&self, healthy: HealthBitset) -> HealthBitset {
        if self.srv_priorities.is_empty() {
            return healthy;
        }
        let mut best = SRV_PRIORITY_NONE;
        healthy.for_each_set_bit(|idx| {
            let priority = self.srv_priority(idx);
            if priority < best {
                best = priority;
            }
        });
        if best == SRV_PRIORITY_NONE {
            // No healthy target belongs to any tier: nothing to prefer.
            return healthy;
        }
        let mut selected = HealthBitset::empty();
        healthy.for_each_set_bit(|idx| {
            let priority = self.srv_priority(idx);
            if priority == best || priority == SRV_PRIORITY_NONE {
                selected.set(idx);
            }
        });
        selected
    }

    /// Vec-path counterpart of [`Self::filter_srv_priority_bitset`], for the
    /// >128-target pools the `u128` bitset cannot represent.
    ///
    /// Filters in place with `Vec::retain`, so it allocates nothing and
    /// preserves the ascending-original-index invariant WRR schedule keys and
    /// `binary_search_by_key` hit resolution depend on.
    #[inline]
    fn filter_srv_priority_vec(&self, healthy: &mut Vec<(usize, &Arc<UpstreamTarget>)>) {
        if self.srv_priorities.is_empty() || healthy.is_empty() {
            return;
        }
        let mut best = SRV_PRIORITY_NONE;
        for &(idx, _) in healthy.iter() {
            let priority = self.srv_priority(idx);
            if priority < best {
                best = priority;
            }
        }
        if best == SRV_PRIORITY_NONE {
            return;
        }
        healthy.retain(|&(idx, _)| {
            let priority = self.srv_priority(idx);
            priority == best || priority == SRV_PRIORITY_NONE
        });
    }

    /// Pre-computed RFC 2782 priority for `idx`, or `SRV_PRIORITY_NONE`.
    ///
    /// An out-of-range index (and the inert empty map) reads as unprioritized,
    /// so a bounds slip can only ever widen eligibility, never silently drop a
    /// target out of every tier.
    #[inline]
    fn srv_priority(&self, idx: usize) -> u32 {
        self.srv_priorities
            .get(idx)
            .copied()
            .unwrap_or(SRV_PRIORITY_NONE)
    }

    /// Resolve the active-eligibility snapshot for the generation the shared
    /// active map currently publishes, recomputing it only when that
    /// generation moved since the last selection on this balancer.
    ///
    /// Ordering: the generation is read (`Acquire`) BEFORE the map is scanned.
    /// A mutation that lands during the scan publishes (`Release`) a higher
    /// generation afterwards, so the snapshot tagged with the older value is
    /// discarded on the next selection — a racing write can be missed for one
    /// selection at most, exactly the window a direct `DashMap` probe has.
    #[inline]
    fn active_eligibility(&self, h: &HealthContext<'_>) -> arc_swap::Guard<Arc<ActiveEligibility>> {
        let generation = h.active_unhealthy.generation();
        let snapshot = self.active_eligibility.load();
        if snapshot.generation == generation && snapshot.map_id == h.active_unhealthy.id() {
            return snapshot;
        }
        self.refresh_active_eligibility(h.active_unhealthy, generation)
    }

    #[cold]
    #[inline(never)]
    fn refresh_active_eligibility(
        &self,
        active: &ActiveUnhealthyTargets,
        generation: u64,
    ) -> arc_swap::Guard<Arc<ActiveEligibility>> {
        let mut unhealthy = vec![0u64; self.target_keys.len().div_ceil(64)].into_boxed_slice();
        let mut any_unhealthy = false;
        for (idx, key) in self.target_keys.iter().enumerate() {
            if active.contains_key(key) {
                unhealthy[idx / 64] |= 1u64 << (idx % 64);
                any_unhealthy = true;
            }
        }
        // Two threads that miss together both store; whichever lands last wins
        // and any snapshot tagged with a stale generation is simply recomputed
        // on the next selection, so no CAS loop is needed.
        self.active_eligibility.store(Arc::new(ActiveEligibility {
            map_id: active.id(),
            generation,
            unhealthy,
            any_unhealthy,
        }));
        self.active_eligibility.load()
    }

    /// Resolve this proxy's passive projection for the generation its
    /// ejection map currently publishes, recomputing only when that
    /// generation moved. Same ordering argument as [`Self::active_eligibility`].
    #[inline]
    fn passive_eligibility(&self, ps: &ProxyHealthState) -> PassiveEligibilityRef {
        let generation = ps.unhealthy.generation();
        let proxy_id = ps.id();
        let table = self.passive_eligibility.load();
        match table
            .iter()
            .position(|entry| entry.proxy_id == proxy_id && entry.generation == generation)
        {
            Some(index) => PassiveEligibilityRef::Cached(table, index),
            None => PassiveEligibilityRef::Fresh(
                self.refresh_passive_eligibility(ps, proxy_id, generation),
            ),
        }
    }

    #[cold]
    #[inline(never)]
    fn refresh_passive_eligibility(
        &self,
        ps: &ProxyHealthState,
        proxy_id: u64,
        generation: u64,
    ) -> Arc<PassiveEligibility> {
        let n = self.host_port_keys.len();
        let mut ejected = vec![0u64; n.div_ceil(64)].into_boxed_slice();
        let mut ejected_by_age: Vec<(usize, u64)> = Vec::new();
        // Per-target probes (not a map walk): `DashMap::iter` allocates a
        // guard per shard, and probing also keeps two targets that share one
        // `host:port` both ejected.
        for (idx, key) in self.host_port_keys.iter().enumerate() {
            if let Some(entry) = ps.unhealthy.get(key) {
                ejected[idx / 64] |= 1u64 << (idx % 64);
                ejected_by_age.push((idx, entry.ejected_at_tick_ms));
            }
        }
        ejected_by_age.sort_unstable_by_key(|&(idx, tick)| (tick, idx));
        let fresh = Arc::new(PassiveEligibility {
            proxy_id,
            generation,
            ejected,
            ejected_by_age: ejected_by_age.into_boxed_slice(),
        });
        // Copy-on-write upsert. `rcu` retries if another refresh raced, so a
        // concurrent refresh for a different proxy is never lost.
        self.passive_eligibility.rcu(|table| {
            let mut next: Vec<Arc<PassiveEligibility>> = Vec::with_capacity(table.len() + 1);
            next.extend(
                table
                    .iter()
                    .filter(|entry| entry.proxy_id != proxy_id)
                    .cloned(),
            );
            if next.len() >= PASSIVE_ELIGIBILITY_TABLE_CAP {
                next.remove(0);
            }
            next.push(Arc::clone(&fresh));
            next
        });
        fresh
    }

    /// Bitset-path health filter shared by the full, index-scoped, and
    /// mask-scoped entry points. Removes active-unhealthy candidates, then
    /// passive ejections, then re-admits the earliest passive ejections the
    /// max-ejection cap (sized to `candidate_count`) requires. Callers apply
    /// the SRV tier filter to the result. Allocation-free.
    ///
    /// Check whether a healthy failover tier (SRV priority or locality /
    /// `failoverPriority` / cross-cluster failover) already meets
    /// `min_health_percent` within `non_panic`, so panic-floor readmission
    /// must NOT restore dead primary-tier targets and defeat healthy failover.
    fn non_panic_satisfies_min_health_bitset(
        &self,
        non_panic: HealthBitset,
        scope: HealthBitset,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
        min_pct: u8,
    ) -> bool {
        if non_panic.is_empty() {
            return false;
        }

        // Step 1: SRV priority tiering (runs before locality selection).
        let (tier_healthy, tier_scope) = if !self.srv_priorities.is_empty() {
            let srv_healthy = self.filter_srv_priority_bitset(non_panic);
            let mut winning_prio = SRV_PRIORITY_NONE;
            for idx in 0..self.targets.len() {
                if srv_healthy.contains(idx) {
                    let prio = self
                        .srv_priorities
                        .get(idx)
                        .copied()
                        .unwrap_or(SRV_PRIORITY_NONE);
                    if prio < winning_prio {
                        winning_prio = prio;
                    }
                }
            }
            let mut srv_scope = HealthBitset::empty();
            for idx in 0..self.targets.len() {
                if scope.contains(idx) {
                    let prio = self
                        .srv_priorities
                        .get(idx)
                        .copied()
                        .unwrap_or(SRV_PRIORITY_NONE);
                    if prio == winning_prio || prio == SRV_PRIORITY_NONE {
                        srv_scope.set(idx);
                    }
                }
            }
            if !below_min_health_floor(srv_healthy.count(), srv_scope.count(), Some(min_pct)) {
                return true;
            }
            (srv_healthy, srv_scope)
        } else {
            (non_panic, scope)
        };

        // Step 2: Locality / failoverPriority / cross-cluster failover tiers.
        if let Some((loc_healthy, loc_total)) = self.locality_winning_tier_counts_bitset(
            tier_healthy,
            tier_scope,
            locality_lb,
            failover_enabled,
        ) && loc_healthy > 0
            && !below_min_health_floor(loc_healthy, loc_total, Some(min_pct))
        {
            return true;
        }

        false
    }

    /// Return `(healthy_count, total_scope_count)` for the winning non-degraded
    /// locality / failover tier in `preferred_locality_bitset`, or `None` when
    /// locality tiering is inactive/flat or in strict degraded fallback.
    fn locality_winning_tier_counts_bitset(
        &self,
        mut healthy: HealthBitset,
        mut scope: HealthBitset,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> Option<(usize, usize)> {
        if self.cross_cluster_failover_present {
            let mut healthy_local = HealthBitset::empty();
            let mut scope_local = HealthBitset::empty();
            let mut scope_remote = HealthBitset::empty();
            for idx in 0..self.targets.len() {
                let is_local = self.local_locality_mask.get(idx).copied().unwrap_or(true);
                if scope.contains(idx) {
                    if is_local {
                        scope_local.set(idx);
                    } else {
                        scope_remote.set(idx);
                    }
                }
                if healthy.contains(idx) && is_local {
                    healthy_local.set(idx);
                }
            }
            if !healthy_local.is_empty() {
                healthy = healthy_local;
                scope = scope_local;
            } else if !scope_remote.is_empty() {
                // Local tier exhausted; failing over to remote cross-cluster
                // gateway tier — evaluate availability against remote targets.
                scope = scope_remote;
            }
        }

        if locality_lb.is_some_and(|state| !state.enabled) {
            return if self.cross_cluster_failover_present {
                Some((healthy.count(), scope.count()))
            } else {
                None
            };
        }

        if let Some(weights) = locality_lb.and_then(|state| state.distribute_weights.as_ref()) {
            let mut h_cnt = 0usize;
            let mut s_cnt = 0usize;
            for idx in 0..self.targets.len() {
                if weights.get(idx).copied().unwrap_or(0) > 0 {
                    if scope.contains(idx) {
                        s_cnt += 1;
                    }
                    if healthy.contains(idx) {
                        h_cnt += 1;
                    }
                }
            }
            if h_cnt > 0 {
                return Some((h_cnt, s_cnt));
            }
        }

        if failover_enabled
            && let Some(ranks) =
                locality_lb.and_then(|state| state.failover_priority_ranks.as_ref())
        {
            let mut best_rank = usize::MAX;
            for idx in 0..self.targets.len() {
                if healthy.contains(idx) {
                    let rank = ranks.get(idx).copied().unwrap_or(usize::MAX);
                    if rank < best_rank {
                        best_rank = rank;
                    }
                }
            }
            if best_rank != usize::MAX {
                let mut h_cnt = 0usize;
                let mut s_cnt = 0usize;
                for idx in 0..self.targets.len() {
                    if ranks.get(idx).copied().unwrap_or(usize::MAX) == best_rank {
                        if scope.contains(idx) {
                            s_cnt += 1;
                        }
                        if healthy.contains(idx) {
                            h_cnt += 1;
                        }
                    }
                }
                return Some((h_cnt, s_cnt));
            }
            return Some((healthy.count(), scope.count()));
        }

        if self.target_locality_ranks.is_empty() {
            if self.locality_lb_strict {
                let mut h_local = 0usize;
                let mut s_local = 0usize;
                for idx in 0..self.targets.len() {
                    if self.local_locality_mask.get(idx).copied().unwrap_or(true) {
                        if scope.contains(idx) {
                            s_local += 1;
                        }
                        if healthy.contains(idx) {
                            h_local += 1;
                        }
                    }
                }
                return (h_local > 0).then_some((h_local, s_local));
            }
            return if self.cross_cluster_failover_present {
                Some((healthy.count(), scope.count()))
            } else {
                None
            };
        }

        let mut best_rank = 3u8;
        for idx in 0..self.targets.len() {
            if healthy.contains(idx) {
                let rank = self.locality_rank(idx);
                if rank < best_rank {
                    best_rank = rank;
                }
            }
        }
        if best_rank < 3 {
            let mut h_cnt = 0usize;
            let mut s_cnt = 0usize;
            for idx in 0..self.targets.len() {
                if self.locality_rank(idx) == best_rank {
                    if scope.contains(idx) {
                        s_cnt += 1;
                    }
                    if healthy.contains(idx) {
                        h_cnt += 1;
                    }
                }
            }
            return Some((h_cnt, s_cnt));
        }

        if let Some(matches) = locality_lb.and_then(|state| state.failover_target_matches.as_ref())
        {
            let mut h_cnt = 0usize;
            let mut s_cnt = 0usize;
            for idx in 0..self.targets.len() {
                if matches.get(idx).copied().unwrap_or(false) {
                    if scope.contains(idx) {
                        s_cnt += 1;
                    }
                    if healthy.contains(idx) {
                        h_cnt += 1;
                    }
                }
            }
            if h_cnt > 0 {
                return Some((h_cnt, s_cnt));
            }
        }

        // Residual targets outside region/failover tiers.
        let mut h_cnt = 0usize;
        let mut s_cnt = 0usize;
        for idx in 0..self.targets.len() {
            let is_failover_match = locality_lb
                .and_then(|state| state.failover_target_matches.as_ref())
                .is_some_and(|matches| matches.get(idx).copied().unwrap_or(false));
            if self.locality_rank(idx) >= 3 && !is_failover_match {
                if scope.contains(idx) {
                    s_cnt += 1;
                }
                if healthy.contains(idx) {
                    h_cnt += 1;
                }
            }
        }
        (h_cnt > 0).then_some((h_cnt, s_cnt))
    }

    /// Vec-path counterpart of [`Self::non_panic_satisfies_min_health_bitset`].
    fn non_panic_satisfies_min_health_vec(
        &self,
        non_panic: &[(usize, &Arc<UpstreamTarget>)],
        scope_indices: Option<&[usize]>,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
        min_pct: u8,
    ) -> bool {
        if non_panic.is_empty() {
            return false;
        }

        let in_scope_iter = || -> Box<dyn Iterator<Item = usize> + '_> {
            match scope_indices {
                Some(indices) => Box::new(indices.iter().copied()),
                None => Box::new(0..self.targets.len()),
            }
        };

        // Step 1: SRV priority tiering.
        let (tier_healthy_indices, tier_scope_indices): (Vec<usize>, Option<Vec<usize>>) =
            if !self.srv_priorities.is_empty() {
                let mut srv_healthy = non_panic.to_vec();
                self.filter_srv_priority_vec(&mut srv_healthy);
                let mut winning_prio = SRV_PRIORITY_NONE;
                for &(idx, _) in &srv_healthy {
                    let prio = self
                        .srv_priorities
                        .get(idx)
                        .copied()
                        .unwrap_or(SRV_PRIORITY_NONE);
                    if prio < winning_prio {
                        winning_prio = prio;
                    }
                }
                let srv_scope: Vec<usize> = in_scope_iter()
                    .filter(|&idx| {
                        let prio = self
                            .srv_priorities
                            .get(idx)
                            .copied()
                            .unwrap_or(SRV_PRIORITY_NONE);
                        prio == winning_prio || prio == SRV_PRIORITY_NONE
                    })
                    .collect();
                if !below_min_health_floor(srv_healthy.len(), srv_scope.len(), Some(min_pct)) {
                    return true;
                }
                (
                    srv_healthy.into_iter().map(|(i, _)| i).collect(),
                    Some(srv_scope),
                )
            } else {
                (non_panic.iter().map(|&(i, _)| i).collect(), None)
            };

        let effective_scope = tier_scope_indices.as_deref().or(scope_indices);

        // Step 2: Locality / failoverPriority / cross-cluster failover tiers.
        if let Some((loc_healthy, loc_total)) = self.locality_winning_tier_counts_vec(
            &tier_healthy_indices,
            effective_scope,
            locality_lb,
            failover_enabled,
        ) && loc_healthy > 0
            && !below_min_health_floor(loc_healthy, loc_total, Some(min_pct))
        {
            return true;
        }

        false
    }

    /// Vec-path counterpart of [`Self::locality_winning_tier_counts_bitset`].
    fn locality_winning_tier_counts_vec(
        &self,
        healthy_in: &[usize],
        scope_in: Option<&[usize]>,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> Option<(usize, usize)> {
        let mut owned_healthy: Option<Vec<usize>> = None;
        let mut owned_scope: Option<Vec<usize>> = None;

        if self.cross_cluster_failover_present {
            let healthy_local: Vec<usize> = healthy_in
                .iter()
                .copied()
                .filter(|&idx| self.local_locality_mask.get(idx).copied().unwrap_or(true))
                .collect();
            let scope_iter = |keep_local: bool| -> Vec<usize> {
                match scope_in {
                    Some(indices) => indices
                        .iter()
                        .copied()
                        .filter(|&idx| {
                            self.local_locality_mask.get(idx).copied().unwrap_or(true) == keep_local
                        })
                        .collect(),
                    None => (0..self.targets.len())
                        .filter(|&idx| {
                            self.local_locality_mask.get(idx).copied().unwrap_or(true) == keep_local
                        })
                        .collect(),
                }
            };
            if !healthy_local.is_empty() {
                owned_healthy = Some(healthy_local);
                owned_scope = Some(scope_iter(true));
            } else {
                let remote = scope_iter(false);
                if !remote.is_empty() {
                    owned_scope = Some(remote);
                }
            }
        }

        let healthy = owned_healthy.as_deref().unwrap_or(healthy_in);
        let scope = owned_scope.as_deref().or(scope_in);
        let scope_len = || scope.map_or(self.targets.len(), <[usize]>::len);
        let count_scope = |pred: &dyn Fn(usize) -> bool| -> usize {
            match scope {
                Some(indices) => indices.iter().copied().filter(|&idx| pred(idx)).count(),
                None => (0..self.targets.len()).filter(|&idx| pred(idx)).count(),
            }
        };

        if locality_lb.is_some_and(|state| !state.enabled) {
            return if self.cross_cluster_failover_present {
                Some((healthy.len(), scope_len()))
            } else {
                None
            };
        }

        if let Some(weights) = locality_lb.and_then(|state| state.distribute_weights.as_ref()) {
            let h_cnt = healthy
                .iter()
                .copied()
                .filter(|&idx| weights.get(idx).copied().unwrap_or(0) > 0)
                .count();
            if h_cnt > 0 {
                let s_cnt = count_scope(&|idx| weights.get(idx).copied().unwrap_or(0) > 0);
                return Some((h_cnt, s_cnt));
            }
        }

        if failover_enabled
            && let Some(ranks) =
                locality_lb.and_then(|state| state.failover_priority_ranks.as_ref())
        {
            let best_rank = healthy
                .iter()
                .copied()
                .map(|idx| ranks.get(idx).copied().unwrap_or(usize::MAX))
                .min()
                .unwrap_or(usize::MAX);
            if best_rank != usize::MAX {
                let h_cnt = healthy
                    .iter()
                    .copied()
                    .filter(|&idx| ranks.get(idx).copied().unwrap_or(usize::MAX) == best_rank)
                    .count();
                let s_cnt =
                    count_scope(&|idx| ranks.get(idx).copied().unwrap_or(usize::MAX) == best_rank);
                return Some((h_cnt, s_cnt));
            }
            return Some((healthy.len(), scope_len()));
        }

        if self.target_locality_ranks.is_empty() {
            if self.locality_lb_strict {
                let h_local = healthy
                    .iter()
                    .copied()
                    .filter(|&idx| self.local_locality_mask.get(idx).copied().unwrap_or(true))
                    .count();
                if h_local == 0 {
                    return None;
                }
                let s_local =
                    count_scope(&|idx| self.local_locality_mask.get(idx).copied().unwrap_or(true));
                return Some((h_local, s_local));
            }
            return if self.cross_cluster_failover_present {
                Some((healthy.len(), scope_len()))
            } else {
                None
            };
        }

        let best_rank = healthy
            .iter()
            .copied()
            .map(|idx| self.locality_rank(idx))
            .min()
            .unwrap_or(3);
        if best_rank < 3 {
            let h_cnt = healthy
                .iter()
                .copied()
                .filter(|&idx| self.locality_rank(idx) == best_rank)
                .count();
            let s_cnt = count_scope(&|idx| self.locality_rank(idx) == best_rank);
            return Some((h_cnt, s_cnt));
        }

        if let Some(matches) = locality_lb.and_then(|state| state.failover_target_matches.as_ref())
        {
            let h_cnt = healthy
                .iter()
                .copied()
                .filter(|&idx| matches.get(idx).copied().unwrap_or(false))
                .count();
            if h_cnt > 0 {
                let s_cnt = count_scope(&|idx| matches.get(idx).copied().unwrap_or(false));
                return Some((h_cnt, s_cnt));
            }
        }

        let is_residual = |idx: usize| {
            let is_failover_match = locality_lb
                .and_then(|state| state.failover_target_matches.as_ref())
                .is_some_and(|matches| matches.get(idx).copied().unwrap_or(false));
            self.locality_rank(idx) >= 3 && !is_failover_match
        };
        let h_cnt = healthy
            .iter()
            .copied()
            .filter(|&idx| is_residual(idx))
            .count();
        (h_cnt > 0).then(|| (h_cnt, count_scope(&is_residual)))
    }

    /// Requires `self.targets.len() <= MAX_BITSET_TARGETS`.
    #[inline]
    fn apply_health_to_mask(
        &self,
        h: &HealthContext<'_>,
        mask: HealthBitset,
        candidate_count: usize,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> HealthBitset {
        let active = self.active_eligibility(h);
        let passive_len = h.proxy_passive.as_ref().map_or(0, |ps| ps.unhealthy.len());
        // Common case: nothing is ejected anywhere that matters to this
        // balancer — two atomic loads and no map traffic.
        if !active.any_unhealthy && passive_len == 0 {
            return mask;
        }

        // Active ejections are not subject to the cap — the target is
        // genuinely unreachable.
        let eligible = mask.bits & !active.unhealthy_u128();
        if passive_len == 0 {
            return HealthBitset::from_bits(eligible);
        }
        let Some(ps) = h.proxy_passive.as_ref() else {
            return HealthBitset::from_bits(eligible);
        };

        // Only indices ejected by passive health alone (not active) count
        // toward the cap and are candidates for re-admission.
        let passive = self.passive_eligibility(ps);
        let passive_only = eligible & passive.ejected_u128();
        let mut bitset = HealthBitset::from_bits(eligible & !passive_only);
        if passive_only == 0 {
            return bitset;
        }
        let ejected_in_scope = passive_only.count_ones() as usize;
        let active_healthy_count = eligible.count_ones() as usize;
        let readmit_by_max =
            passive_readmit_count_by_max(ejected_in_scope, candidate_count, h.max_ejection_percent);
        if readmit_by_max >= ejected_in_scope {
            return HealthBitset::from_bits(eligible);
        }
        if readmit_by_max > 0 {
            let mut readmitted = 0usize;
            for &(idx, _) in passive.ejected_by_age.iter() {
                if readmitted == readmit_by_max {
                    break;
                }
                if idx < MAX_BITSET_TARGETS && passive_only & (1u128 << idx) != 0 {
                    bitset.set(idx);
                    readmitted += 1;
                }
            }
        }
        let retained_ejected = ejected_in_scope.saturating_sub(readmit_by_max);
        let healthy_after_max = active_healthy_count.saturating_sub(retained_ejected);
        if let Some(min_pct) = h.min_health_percent.filter(|&p| p > 0)
            && below_min_health_floor(healthy_after_max, candidate_count, Some(min_pct))
            && !self.non_panic_satisfies_min_health_bitset(
                bitset,
                mask,
                locality_lb,
                failover_enabled,
                min_pct,
            )
        {
            return HealthBitset::from_bits(eligible);
        }
        bitset
    }

    /// Vec-path passive filter. `healthy` is ascending by original index and
    /// already excludes active-unhealthy targets; ejected candidates the cap
    /// does not re-admit are removed in place so the ordering invariant holds
    /// without a re-sort. Allocates only when a cap actually re-admits.
    #[allow(clippy::too_many_arguments)]
    fn apply_passive_ejections_vec(
        &self,
        h: &HealthContext<'_>,
        ps: &ProxyHealthState,
        candidate_count: usize,
        scope_indices: Option<&[usize]>,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
        healthy: &mut Vec<(usize, &Arc<UpstreamTarget>)>,
    ) {
        let passive = self.passive_eligibility(ps);
        if passive.ejected_by_age.is_empty() {
            return;
        }
        if h.max_ejection_percent.is_none()
            && !h.min_health_percent.is_some_and(|min_pct| min_pct > 0)
        {
            healthy.retain(|(idx, _)| !passive.is_ejected(*idx));
            return;
        }
        let in_scope = |idx: usize| {
            healthy
                .binary_search_by_key(&idx, |(candidate, _)| *candidate)
                .is_ok()
        };
        let ejected_in_scope = passive
            .ejected_by_age
            .iter()
            .filter(|(idx, _)| in_scope(*idx))
            .count();
        let active_healthy_count = healthy.len();
        let readmit_by_max =
            passive_readmit_count_by_max(ejected_in_scope, candidate_count, h.max_ejection_percent);
        if readmit_by_max >= ejected_in_scope {
            return;
        }
        let retained_ejected = ejected_in_scope.saturating_sub(readmit_by_max);
        let healthy_after_max = active_healthy_count.saturating_sub(retained_ejected);

        let keep: Vec<usize> = if readmit_by_max > 0 {
            let mut keep = Vec::with_capacity(readmit_by_max);
            for &(idx, _) in passive.ejected_by_age.iter() {
                if keep.len() == readmit_by_max {
                    break;
                }
                if in_scope(idx) {
                    keep.push(idx);
                }
            }
            keep.sort_unstable();
            keep
        } else {
            Vec::new()
        };

        if let Some(min_pct) = h.min_health_percent.filter(|&p| p > 0)
            && below_min_health_floor(healthy_after_max, candidate_count, Some(min_pct))
        {
            let non_panic: Vec<(usize, &Arc<UpstreamTarget>)> = healthy
                .iter()
                .copied()
                .filter(|(idx, _)| !passive.is_ejected(*idx) || keep.binary_search(idx).is_ok())
                .collect();
            if self.non_panic_satisfies_min_health_vec(
                &non_panic,
                scope_indices,
                locality_lb,
                failover_enabled,
                min_pct,
            ) {
                *healthy = non_panic;
            }
            // Otherwise panic triggers: leave `healthy` (all active-healthy
            // candidates, with all passive-only ejections re-admitted) intact.
            return;
        }

        if keep.is_empty() {
            healthy.retain(|(idx, _)| !passive.is_ejected(*idx));
        } else {
            healthy.retain(|(idx, _)| !passive.is_ejected(*idx) || keep.binary_search(idx).is_ok());
        }
    }

    /// Compute a stack-allocated bitset of healthy target indices. Active
    /// eligibility comes from the generation-cached snapshot and passive
    /// ejections from the proxy's own (small) map, so the all-healthy common
    /// case touches no `DashMap` at all. All subsequent algorithm steps use
    /// free bit tests on the resulting bitset.
    ///
    /// Requires `self.targets.len() <= MAX_BITSET_TARGETS`.
    #[inline]
    fn compute_health_bitset(&self, health: Option<&HealthContext<'_>>) -> HealthBitset {
        let n = self.targets.len();
        let Some(h) = health else {
            return self.filter_srv_priority_bitset(HealthBitset::all(n));
        };
        self.filter_srv_priority_bitset(self.apply_health_to_mask(
            h,
            HealthBitset::all(n),
            n,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        ))
    }

    /// Compute healthy indices for a pre-filtered target set. This keeps
    /// passive max-ejection caps and priority-aware panic floors scoped to the
    /// actual candidate pool, such as a DestinationRule port-level override,
    /// instead of diluting them across unrelated targets on other ports.
    #[inline]
    fn compute_health_bitset_for_indices_with_locality(
        &self,
        health: Option<&HealthContext<'_>>,
        indices: &[usize],
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> HealthBitset {
        // RFC 2782 tier selection is not a health filter: it must run on the
        // `None`-health, all-healthy, and post-ejection paths alike, or an
        // all-healthy subset / per-port dispatch would round-robin a DR tier
        // alongside its primary tier.
        let Some(h) = health else {
            return self.filter_srv_priority_bitset(bitset_for_indices(indices));
        };
        // Candidates beyond `targets.len()` cannot occur on this path (subset
        // and port lanes are built from the same target list); the mask drops
        // them and the cap keeps the caller's `indices.len()` sizing.
        let mask = HealthBitset::from_bits(
            bitset_for_indices(indices).bits & HealthBitset::all(self.targets.len()).bits,
        );
        self.filter_srv_priority_bitset(self.apply_health_to_mask(
            h,
            mask,
            indices.len(),
            locality_lb,
            failover_enabled,
        ))
    }

    /// Alloc-free analogue of [`Self::compute_health_bitset_for_indices`] that
    /// takes a candidate `mask` (a stack `u128` bitset) instead of an index
    /// slice. The passive max-ejection cap is sized against the mask's popcount
    /// (`mask.count()`) — the candidate-pool size — so subset / subset∩port
    /// dispatches scope the cap to the actual candidates without allocating a
    /// per-request index `Vec`. The returned healthy bitset is a subset of
    /// `mask` (only candidates in the mask can be set).
    #[inline]
    fn compute_health_bitset_for_mask(
        &self,
        health: Option<&HealthContext<'_>>,
        mask: &HealthBitset,
    ) -> HealthBitset {
        self.compute_health_bitset_for_mask_with_locality(
            health,
            mask,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        )
    }

    #[inline]
    fn compute_health_bitset_for_mask_with_locality(
        &self,
        health: Option<&HealthContext<'_>>,
        mask: &HealthBitset,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> HealthBitset {
        let Some(h) = health else {
            return self.filter_srv_priority_bitset(*mask);
        };
        let candidate_count = mask.count();
        let in_range =
            HealthBitset::from_bits(mask.bits & HealthBitset::all(self.targets.len()).bits);
        self.filter_srv_priority_bitset(self.apply_health_to_mask(
            h,
            in_range,
            candidate_count,
            locality_lb,
            failover_enabled,
        ))
    }

    /// Collect healthy targets into a Vec — fallback for upstreams with >128
    /// targets that cannot use the bitset fast path.
    ///
    /// Returned pairs are always ascending by original target index so WRR
    /// schedule keys stay membership-stable and hit resolution can
    /// `binary_search_by_key`.
    fn healthy_targets_vec(
        &self,
        health: Option<&HealthContext<'_>>,
    ) -> Vec<(usize, &Arc<UpstreamTarget>)> {
        let n = self.targets.len();
        let Some(h) = health else {
            let mut all: Vec<(usize, &Arc<UpstreamTarget>)> =
                self.targets.iter().enumerate().collect();
            self.filter_srv_priority_vec(&mut all);
            return all;
        };

        let active = self.active_eligibility(h);
        let passive_len = h.proxy_passive.as_ref().map_or(0, |ps| ps.unhealthy.len());

        // Sized up front: the old grow-by-doubling `Vec::new()` cost ~10
        // reallocations per selection at 1,000 targets.
        let mut healthy: Vec<(usize, &Arc<UpstreamTarget>)> = Vec::with_capacity(n);
        if active.any_unhealthy {
            healthy.extend(
                self.targets
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !active.is_unhealthy(*i)),
            );
        } else {
            healthy.extend(self.targets.iter().enumerate());
        }

        if passive_len > 0
            && let Some(ps) = h.proxy_passive.as_ref()
        {
            self.apply_passive_ejections_vec(
                h,
                ps,
                n,
                None,
                self.locality_lb.as_ref(),
                self.failover_enabled,
                &mut healthy,
            );
        }

        self.filter_srv_priority_vec(&mut healthy);
        healthy
    }

    /// Vec fallback equivalent of `compute_health_bitset_for_indices`.
    ///
    /// Like [`Self::healthy_targets_vec`], results are ascending by original
    /// index (input `indices` are already ascending from subset/port
    /// construction; readmits are re-sorted).
    fn healthy_targets_vec_for_indices(
        &self,
        health: Option<&HealthContext<'_>>,
        indices: &[usize],
    ) -> Vec<(usize, &Arc<UpstreamTarget>)> {
        self.healthy_targets_vec_for_indices_with_locality(
            health,
            indices,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        )
    }

    fn healthy_targets_vec_for_indices_with_locality(
        &self,
        health: Option<&HealthContext<'_>>,
        indices: &[usize],
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> Vec<(usize, &Arc<UpstreamTarget>)> {
        let Some(h) = health else {
            let mut all: Vec<(usize, &Arc<UpstreamTarget>)> = indices
                .iter()
                .copied()
                .filter_map(|idx| self.targets.get(idx).map(|target| (idx, target)))
                .collect();
            self.filter_srv_priority_vec(&mut all);
            return all;
        };

        let active = self.active_eligibility(h);
        let passive_len = h.proxy_passive.as_ref().map_or(0, |ps| ps.unhealthy.len());

        let mut healthy: Vec<(usize, &Arc<UpstreamTarget>)> = Vec::with_capacity(indices.len());
        for &i in indices {
            let Some(target) = self.targets.get(i) else {
                continue;
            };
            if active.is_unhealthy(i) {
                continue;
            }
            healthy.push((i, target));
        }

        if passive_len > 0
            && let Some(ps) = h.proxy_passive.as_ref()
        {
            self.apply_passive_ejections_vec(
                h,
                ps,
                indices.len(),
                Some(indices),
                locality_lb,
                failover_enabled,
                &mut healthy,
            );
        }

        self.filter_srv_priority_vec(&mut healthy);
        healthy
    }

    #[inline]
    fn locality_rank(&self, idx: usize) -> u8 {
        // Empty `target_locality_ranks` means no source locality is set, in
        // which case callers short-circuit before reaching this helper.
        self.target_locality_ranks.get(idx).copied().unwrap_or(3)
    }

    #[inline]
    /// Resolve the locality-preferred candidate subset for the bitset path.
    ///
    /// `candidates` is the health-filtered pool to prefer within; `scope` is the
    /// unfiltered candidate membership it was derived from (the full upstream,
    /// or a port/subset/exclude-scoped pool). `scope` is only consulted on the
    /// strict no-source path to decide whether configured-local endpoints exist
    /// in this scope, so strict mode can fail closed to (possibly unhealthy)
    /// local endpoints instead of widening to healthy remote-cluster endpoints.
    ///
    /// Returns `(preferred, degraded)`. `degraded` is true only when strict mode
    /// had no healthy local candidate and fell back to scope-local endpoints that
    /// were filtered out by health — i.e. the caller is serving an unhealthy
    /// local target and should mark the selection as a degraded fallback.
    fn preferred_locality_bitset(
        &self,
        candidates: &HealthBitset,
        scope: &HealthBitset,
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> (HealthBitset, bool) {
        // [R5-2]/[R6-1]/[R6-2] Cross-cluster east-west GATEWAY targets are
        // ALWAYS-failover: they must never share round-robin with healthy local
        // endpoints, regardless of locality-LB config — the `enabled: false`
        // short-circuit, distribute weights, ranked tiers, or the no-source path
        // each otherwise leak the gateway into the mixed pool. Pre-filter the
        // candidate pool to healthy LOCAL endpoints whenever any exist, so every
        // path below sees only locals; when NO healthy local remains, the gateway
        // stays and is selected (failover). Strict mode still runs below on the
        // filtered pool and keeps its own fail-closed-to-unhealthy-local contract
        // via `scope`.
        let failover_filtered;
        let candidates = if self.cross_cluster_failover_present {
            let mut healthy_local = HealthBitset::empty();
            for idx in 0..self.targets.len() {
                if candidates.contains(idx)
                    && self.local_locality_mask.get(idx).copied().unwrap_or(true)
                {
                    healthy_local.set(idx);
                }
            }
            if healthy_local.is_empty() {
                candidates
            } else {
                failover_filtered = healthy_local;
                &failover_filtered
            }
        } else {
            candidates
        };

        // Operator-disabled locality LB short-circuits the priority tier
        // preference entirely (Istio `localityLbSetting.enabled: false`).
        if locality_lb.is_some_and(|state| !state.enabled) {
            return (*candidates, false);
        }

        // distribute-mode: restrict the candidate set to targets the
        // operator put weight on. Algorithm dispatch later picks one weighted
        // distribute bucket inside this union and runs the configured endpoint
        // algorithm there. We do this before priority-tier preference because
        // Istio treats distribute and priority as mutually exclusive.
        if let Some(weights) = locality_lb.and_then(|state| state.distribute_weights.as_ref()) {
            let mut masked = HealthBitset::empty();
            for idx in 0..self.targets.len() {
                if candidates.contains(idx) && weights.get(idx).copied().unwrap_or(0) > 0 {
                    masked.set(idx);
                }
            }
            if !masked.is_empty() {
                return (masked, false);
            }
            // Operator typo or every weighted target unhealthy: keep
            // evaluating the normal locality tiers below so exact/zone/region
            // preference still applies before the final residual candidate
            // fallback.
        }

        // When failover is enabled, failoverPriority replaces the default
        // region/zone/subzone tiers.
        // Prefer the lowest (best) healthy rank; when every ranked target is
        // unhealthy fall through to the residual candidate set.
        if failover_enabled
            && let Some(ranks) =
                locality_lb.and_then(|state| state.failover_priority_ranks.as_ref())
        {
            return (
                self.preferred_failover_priority_bitset(candidates, ranks),
                false,
            );
        }

        // No source locality → no tier preference. Default (fail-open) returns
        // the input unchanged. Strict mode restricts to LOCAL endpoints and fails
        // CLOSED to unhealthy local rather than widening to remote
        // (`strict_local_bitset`). Cross-cluster failover already pre-filtered the
        // candidate pool above, so `candidates` here is local-only when healthy
        // local exists, or the gateway when it does not.
        if self.target_locality_ranks.is_empty() {
            if self.locality_lb_strict {
                return self.strict_local_bitset(candidates, scope);
            }
            return (*candidates, false);
        }

        let mut exact = HealthBitset::empty();
        let mut zone = HealthBitset::empty();
        let mut region = HealthBitset::empty();
        for idx in 0..self.targets.len() {
            if !candidates.contains(idx) {
                continue;
            }
            match self.locality_rank(idx) {
                0 => exact.set(idx),
                1 => zone.set(idx),
                2 => region.set(idx),
                _ => {}
            }
        }

        if !exact.is_empty() {
            return (exact, false);
        }
        if !zone.is_empty() {
            return (zone, false);
        }
        if !region.is_empty() {
            return (region, false);
        }

        // Failover override sits between the region tier and the unfiltered
        // candidate set: when the source region is exhausted, prefer the
        // operator-configured failover region before falling through.
        if let Some(matches) = locality_lb.and_then(|state| state.failover_target_matches.as_ref())
        {
            let mut failover = HealthBitset::empty();
            for idx in 0..self.targets.len() {
                if candidates.contains(idx) && matches.get(idx).copied().unwrap_or(false) {
                    failover.set(idx);
                }
            }
            if !failover.is_empty() {
                return (failover, false);
            }
        }

        (*candidates, false)
    }

    #[inline]
    fn preferred_failover_priority_bitset(
        &self,
        candidates: &HealthBitset,
        ranks: &[usize],
    ) -> HealthBitset {
        let mut best_rank = usize::MAX;
        for idx in 0..self.targets.len() {
            if !candidates.contains(idx) {
                continue;
            }
            let rank = ranks.get(idx).copied().unwrap_or(usize::MAX);
            if rank < best_rank {
                best_rank = rank;
            }
        }
        if best_rank == usize::MAX {
            return *candidates;
        }
        let mut preferred = HealthBitset::empty();
        for idx in 0..self.targets.len() {
            if candidates.contains(idx)
                && ranks.get(idx).copied().unwrap_or(usize::MAX) == best_rank
            {
                preferred.set(idx);
            }
        }
        if preferred.is_empty() {
            *candidates
        } else {
            preferred
        }
    }

    fn preferred_failover_priority_candidates<'a>(
        &self,
        candidates: Vec<(usize, &'a Arc<UpstreamTarget>)>,
        ranks: &[usize],
    ) -> Vec<(usize, &'a Arc<UpstreamTarget>)> {
        let mut best_rank = usize::MAX;
        for (idx, _) in &candidates {
            let rank = ranks.get(*idx).copied().unwrap_or(usize::MAX);
            if rank < best_rank {
                best_rank = rank;
            }
        }
        if best_rank == usize::MAX {
            return candidates;
        }
        let preferred: Vec<(usize, &'a Arc<UpstreamTarget>)> = candidates
            .iter()
            .copied()
            .filter(|(idx, _)| ranks.get(*idx).copied().unwrap_or(usize::MAX) == best_rank)
            .collect();
        if preferred.is_empty() {
            candidates
        } else {
            preferred
        }
    }

    fn preferred_locality_candidates<'a>(
        &'a self,
        candidates: Vec<(usize, &'a Arc<UpstreamTarget>)>,
        scope_indices: &[usize],
        locality_lb: Option<&LocalityLbState>,
        failover_enabled: bool,
    ) -> (Vec<(usize, &'a Arc<UpstreamTarget>)>, bool) {
        // Mirror `preferred_locality_bitset` semantics on the Vec path so the
        // > 128-target fallback agrees with the bitset path. `scope_indices` is
        // the unfiltered candidate membership and is only consulted on the
        // strict no-source path. Returns `(preferred, degraded)` where `degraded`
        // marks a strict fail-closed fallback to unhealthy local endpoints.

        // [R5-2]/[R6-1]/[R6-2] Cross-cluster failover pre-filter (Vec counterpart
        // of the bitset path): restrict to healthy LOCAL endpoints whenever any
        // exist so the always-failover gateway never shares round-robin with
        // healthy locals — regardless of locality-LB config; when none remain,
        // keep the gateway so it is selected (failover).
        let candidates = if self.cross_cluster_failover_present {
            let healthy_local: Vec<(usize, &'a Arc<UpstreamTarget>)> = candidates
                .iter()
                .copied()
                .filter(|(idx, _)| self.local_locality_mask.get(*idx).copied().unwrap_or(true))
                .collect();
            if healthy_local.is_empty() {
                candidates
            } else {
                healthy_local
            }
        } else {
            candidates
        };

        if locality_lb.is_some_and(|state| !state.enabled) {
            return (candidates, false);
        }

        // distribute-mode: restrict to operator-weighted targets when any are
        // available. If every weighted target is missing, continue into the
        // normal locality tiers below.
        if let Some(weights) = locality_lb.and_then(|state| state.distribute_weights.as_ref()) {
            let masked: Vec<(usize, &'a Arc<UpstreamTarget>)> = candidates
                .iter()
                .copied()
                .filter(|(idx, _)| weights.get(*idx).copied().unwrap_or(0) > 0)
                .collect();
            if !masked.is_empty() {
                return (masked, false);
            }
        }

        // When failover is enabled, failoverPriority replaces the default
        // region/zone/subzone tiers.
        if failover_enabled
            && let Some(ranks) =
                locality_lb.and_then(|state| state.failover_priority_ranks.as_ref())
        {
            return (
                self.preferred_failover_priority_candidates(candidates, ranks),
                false,
            );
        }

        // No source locality → no tier preference. Default returns the mixed
        // local + remote pool; STRICT mode fails closed to local
        // (`strict_local_candidates`). Cross-cluster failover already pre-filtered
        // the pool above. Vec-path counterpart of `preferred_locality_bitset`.
        if self.target_locality_ranks.is_empty() {
            if self.locality_lb_strict {
                return self.strict_local_candidates(candidates, scope_indices);
            }
            return (candidates, false);
        }

        let mut best_rank = 3;
        let mut preferred = Vec::new();
        for candidate in candidates.iter().copied() {
            let rank = self.locality_rank(candidate.0);
            if rank >= 3 {
                continue;
            }
            if rank < best_rank {
                preferred.clear();
                best_rank = rank;
            }
            if rank == best_rank {
                preferred.push(candidate);
            }
        }

        if !preferred.is_empty() {
            return (preferred, false);
        }

        if let Some(matches) = locality_lb.and_then(|state| state.failover_target_matches.as_ref())
        {
            let failover: Vec<(usize, &'a Arc<UpstreamTarget>)> = candidates
                .iter()
                .copied()
                .filter(|(idx, _)| matches.get(*idx).copied().unwrap_or(false))
                .collect();
            if !failover.is_empty() {
                return (failover, false);
            }
        }

        (candidates, false)
    }

    /// Log the "strict locality LB found no local endpoints" widen-to-full-pool
    /// warning at most once per balancer instance. Used only when the upstream
    /// has no configured local endpoints; strict mode must not widen merely
    /// because configured local endpoints are currently unhealthy/ejected.
    #[cold]
    fn warn_strict_locality_widen(&self) {
        if !self
            .locality_strict_widen_warned
            .swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                upstream = %self.upstream_id_log(),
                "FERRUM_MESH_LOCALITY_LB_STRICT is set but this upstream has no \
                 source locality AND no local-locality endpoints; widening to the \
                 full healthy pool (local + remote) to avoid black-holing traffic. \
                 Set the workload's topology.kubernetes.io/region|zone labels (or \
                 FERRUM_K8S_NODE_LOCALITY_ENABLED) so local-first preference can \
                 apply."
            );
        }
    }

    /// Best-effort upstream id for diagnostics, recovered from the precomputed
    /// `target_keys` (format `upstream_id::host:port`). Used only on the cold
    /// strict-widen warning path, so a linear peek at the first key is fine.
    fn upstream_id_log(&self) -> &str {
        self.target_keys
            .first()
            .and_then(|key| key.split("::").next())
            .unwrap_or("<unknown>")
    }

    /// Strict local-first restriction for the bitset path: keep only candidates
    /// whose locality marks them LOCAL (precomputed in `local_locality_mask`).
    ///
    /// `candidates` is the health-filtered pool; `scope` is the unfiltered
    /// candidate membership it was derived from. Behavior when no *healthy*
    /// local candidate exists:
    /// - If this scope has configured-local endpoints (present in `scope` but
    ///   filtered out by health), fail closed to those unhealthy local
    ///   endpoints — return them with `degraded = true` — instead of widening to
    ///   healthy remote-cluster endpoints.
    /// - If this scope has no local endpoint at all, widen back to the input
    ///   (warn once) to preserve availability for genuinely remote-only scopes.
    ///
    /// Returns `(set, degraded)`. The set is non-empty whenever `scope` is
    /// non-empty, so callers never have to re-widen a black-holed empty result.
    #[inline]
    fn strict_local_bitset(
        &self,
        candidates: &HealthBitset,
        scope: &HealthBitset,
    ) -> (HealthBitset, bool) {
        if self.local_locality_mask.is_empty() {
            // Defensive: mask is always populated when strict mode is on, but if
            // it is somehow empty there is no local/remote signal — return the
            // input unchanged rather than dropping every candidate.
            return (*candidates, false);
        }
        let mut local = HealthBitset::empty();
        for idx in 0..self.targets.len() {
            if candidates.contains(idx)
                && self.local_locality_mask.get(idx).copied().unwrap_or(true)
            {
                local.set(idx);
            }
        }
        if !local.is_empty() {
            return (local, false);
        }
        // No healthy local. Decide between failing closed to unhealthy local and
        // widening to remote based on whether THIS scope has any local endpoint.
        let mut scope_local = HealthBitset::empty();
        for idx in 0..self.targets.len() {
            if scope.contains(idx) && self.local_locality_mask.get(idx).copied().unwrap_or(true) {
                scope_local.set(idx);
            }
        }
        if !scope_local.is_empty() {
            return (scope_local, true);
        }
        self.warn_strict_locality_widen();
        (*candidates, false)
    }

    /// Vec-path counterpart of [`Self::strict_local_bitset`] for the >128-target
    /// fallback. `scope_indices` is the unfiltered candidate membership.
    fn strict_local_candidates<'a>(
        &'a self,
        candidates: Vec<(usize, &'a Arc<UpstreamTarget>)>,
        scope_indices: &[usize],
    ) -> (Vec<(usize, &'a Arc<UpstreamTarget>)>, bool) {
        if self.local_locality_mask.is_empty() {
            return (candidates, false);
        }
        let local: Vec<(usize, &'a Arc<UpstreamTarget>)> = candidates
            .iter()
            .copied()
            .filter(|(idx, _)| self.local_locality_mask.get(*idx).copied().unwrap_or(true))
            .collect();
        if !local.is_empty() {
            return (local, false);
        }
        // No healthy local: fail closed to this scope's (unhealthy) local
        // endpoints when it has any, else widen to the input (remote-only scope).
        let scope_local: Vec<(usize, &'a Arc<UpstreamTarget>)> = scope_indices
            .iter()
            .copied()
            .filter(|idx| self.local_locality_mask.get(*idx).copied().unwrap_or(true))
            .map(|idx| (idx, &self.targets[idx]))
            .collect();
        if !scope_local.is_empty() {
            return (scope_local, true);
        }
        self.warn_strict_locality_widen();
        (candidates, false)
    }

    fn distribute_pick(
        &self,
        ctx_key: &str,
        total: u64,
        algorithm: LoadBalancerAlgorithm,
        distribute_counter: &SelectionCounterShards,
    ) -> u64 {
        let raw = match algorithm {
            LoadBalancerAlgorithm::ConsistentHashing => fx_hash_str(ctx_key),
            _ => selection_counter_ticket(distribute_counter),
        };
        golden_ratio_hash(raw) % total
    }

    /// Pick one distribute locality bucket that has at least one candidate,
    /// then return that bucket as a bitset. The caller still runs the configured
    /// endpoint algorithm inside the returned set.
    fn distribute_group_bitset(
        &self,
        healthy: &HealthBitset,
        ctx_key: &str,
        algorithm: LoadBalancerAlgorithm,
        locality_lb: Option<&LocalityLbState>,
    ) -> Option<HealthBitset> {
        let state = locality_lb?;
        let groups = state.distribute_groups.as_ref()?;
        let mut total = 0u64;
        for group in groups {
            if group
                .target_indices
                .iter()
                .any(|idx| healthy.contains(*idx))
            {
                total = total.saturating_add(group.weight);
            }
        }
        if total == 0 {
            return None;
        }

        let pick = self.distribute_pick(ctx_key, total, algorithm, &state.distribute_counter);
        let mut acc = 0u64;
        let mut first_eligible = None;
        for group in groups {
            let mut masked = HealthBitset::empty();
            for &idx in &group.target_indices {
                if healthy.contains(idx) {
                    masked.set(idx);
                }
            }
            if masked.is_empty() {
                continue;
            }
            if first_eligible.is_none() {
                first_eligible = Some(masked);
            }
            acc = acc.saturating_add(group.weight);
            if pick < acc {
                return Some(masked);
            }
        }
        first_eligible
    }

    /// Vec-path counterpart of `distribute_group_bitset` for the >128-target
    /// fallback. Returns candidates from one weighted locality bucket.
    fn distribute_group_candidates<'a>(
        &self,
        candidates: &[(usize, &'a Arc<UpstreamTarget>)],
        ctx_key: &str,
        algorithm: LoadBalancerAlgorithm,
        locality_lb: Option<&LocalityLbState>,
    ) -> Option<Vec<(usize, &'a Arc<UpstreamTarget>)>> {
        let state = locality_lb?;
        let groups = state.distribute_groups.as_ref()?;

        let mut total = 0u64;
        for group in groups {
            if candidates
                .iter()
                .any(|(idx, _)| group.target_membership.get(*idx).copied().unwrap_or(false))
            {
                total = total.saturating_add(group.weight);
            }
        }
        if total == 0 {
            return None;
        }

        let pick = self.distribute_pick(ctx_key, total, algorithm, &state.distribute_counter);
        let mut acc = 0u64;
        let mut first_eligible = None;
        for group in groups {
            let masked: Vec<(usize, &'a Arc<UpstreamTarget>)> = candidates
                .iter()
                .copied()
                .filter(|(idx, _)| group.target_membership.get(*idx).copied().unwrap_or(false))
                .collect();
            if masked.is_empty() {
                continue;
            }
            if first_eligible.is_none() {
                first_eligible = Some(masked.clone());
            }
            acc = acc.saturating_add(group.weight);
            if pick < acc {
                return Some(masked);
            }
        }
        first_eligible
    }

    /// Candidate mask for a port+subset dispatch: the indices present in BOTH
    /// `subset_indices` and `port_indices` (subset∩port), as a stack `u128`
    /// bitset. Used to scope the passive ejection cap to subset∩port instead of
    /// the whole port. Both slices hold in-bounds indices `< MAX_BITSET_TARGETS`
    /// (this is the ≤128-target bitset path), so the intersection is a register
    /// AND of two stack `u128`s — no per-request heap allocation.
    #[inline]
    fn subset_port_mask(&self, subset_indices: &[usize], port_indices: &[usize]) -> HealthBitset {
        bitset_for_indices(subset_indices).intersect(&bitset_for_indices(port_indices))
    }

    /// Vec-fallback (>128 targets) equivalent of [`Self::subset_port_mask`].
    /// Indices may be `>= MAX_BITSET_TARGETS`, so port membership is tested
    /// against a `Vec<bool>` mask sized to the full target count instead of a
    /// `u128` bitset.
    fn subset_port_intersection_vec(
        &self,
        subset_indices: &[usize],
        port_indices: &[usize],
    ) -> Vec<usize> {
        let port_mask = membership_mask_for_indices(self.targets.len(), port_indices);
        subset_indices
            .iter()
            .copied()
            .filter(|&idx| port_mask.get(idx).copied().unwrap_or(false))
            .collect()
    }

    /// Stack bitset of targets eligible for `destination`'s address family.
    /// Requires `self.targets.len() <= MAX_BITSET_TARGETS`.
    fn family_eligibility_bitset(&self, destination: IpAddr) -> HealthBitset {
        debug_assert!(self.targets.len() <= MAX_BITSET_TARGETS);
        let mut bits = 0u128;
        for (i, target) in self.targets.iter().enumerate() {
            if i >= MAX_BITSET_TARGETS {
                break;
            }
            if backend_host_matches_ip_family(&target.host, destination) {
                bits |= 1u128 << i;
            }
        }
        HealthBitset::from_bits(bits)
    }

    /// Vec-fallback (>128 targets) equivalent of [`Self::family_eligibility_bitset`].
    fn family_eligibility_indices(&self, destination: IpAddr) -> Vec<usize> {
        self.targets
            .iter()
            .enumerate()
            .filter(|(_, target)| backend_host_matches_ip_family(&target.host, destination))
            .map(|(idx, _)| idx)
            .collect()
    }

    pub fn select(
        &self,
        ctx_key: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let n = self.targets.len();
        if n == 0 {
            return None;
        }

        // For >128 targets, fall back to the Vec-based path.
        if n > MAX_BITSET_TARGETS {
            return self.select_vec_fallback(ctx_key, health);
        }

        // Single-pass health bitset: every DashMap lookup happens here, once.
        let healthy = self.compute_health_bitset(health);

        let scope = HealthBitset::all(n);
        if healthy.is_empty() {
            // All targets unhealthy — degraded mode fallback using all targets.
            let (all, _) = self.preferred_locality_bitset(
                &scope,
                &scope,
                self.locality_lb.as_ref(),
                self.failover_enabled,
            );
            return self
                .select_with_bitset(ctx_key, &all)
                .map(|target| TargetSelection {
                    target,
                    is_fallback: true,
                });
        }

        let (healthy, degraded) = self.preferred_locality_bitset(
            &healthy,
            &scope,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        );
        self.select_with_bitset(ctx_key, &healthy)
            .map(|target| TargetSelection {
                target,
                is_fallback: degraded,
            })
    }

    /// Select among backends whose literal address shares `destination`'s family.
    ///
    /// Family membership is an eligibility scope, not a post-selection rewrite:
    /// active/passive health, locality/failover, weights, and the configured
    /// algorithm all run inside that scope. An empty same-family pool returns
    /// `None` (fail closed). When same-family backends exist but all are
    /// unhealthy, degraded fallback stays inside the family — it never crosses
    /// to the other address family.
    pub fn select_matching_family(
        &self,
        ctx_key: &str,
        health: Option<&HealthContext<'_>>,
        destination: IpAddr,
    ) -> Option<TargetSelection> {
        let n = self.targets.len();
        if n == 0 {
            return None;
        }

        if n > MAX_BITSET_TARGETS {
            return self.select_matching_family_vec_fallback(ctx_key, health, destination);
        }

        let family_scope = self.family_eligibility_bitset(destination);
        if family_scope.is_empty() {
            return None;
        }

        let healthy = self.compute_health_bitset_for_mask(health, &family_scope);
        if healthy.is_empty() {
            let (all, _) = self.preferred_locality_bitset(
                &family_scope,
                &family_scope,
                self.locality_lb.as_ref(),
                self.failover_enabled,
            );
            return self
                .select_with_bitset(ctx_key, &all)
                .map(|target| TargetSelection {
                    target,
                    is_fallback: true,
                });
        }

        let (healthy, degraded) = self.preferred_locality_bitset(
            &healthy,
            &family_scope,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        );
        self.select_with_bitset(ctx_key, &healthy)
            .map(|target| TargetSelection {
                target,
                is_fallback: degraded,
            })
    }

    /// Select a target from a named subset, intersecting subset membership
    /// with the health bitset. Unknown, empty, or fully unhealthy subsets
    /// return `None` so config typos and subset outages cannot silently route
    /// across the whole upstream.
    pub fn select_from_subset(
        &self,
        ctx_key: &str,
        subset_name: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let n = self.targets.len();
        if n == 0 {
            return None;
        }

        let subset_target_indices = match self.subset_indices.get(subset_name) {
            Some(indices) if !indices.is_empty() => indices,
            Some(_) => return None,
            None => return None,
        };
        let algorithm = self.subset_algorithm(subset_name);
        let wrr_state = self.subset_wrr_state(subset_name);
        let hash_ring = self.subset_hash_ring(subset_name);

        // For >128 targets, use the Vec path directly.
        if n > MAX_BITSET_TARGETS {
            return self.select_subset_vec_fallback(
                ctx_key,
                subset_name,
                subset_target_indices,
                health,
            );
        }

        // Compute the health bitset scoped to the subset's candidate pool, so a
        // subset-scoped ejection cap is sized against the subset target count —
        // not the full upstream (which would dilute the cap and let a
        // small-subset/large-upstream combination keep the whole subset ejected).
        // The returned bitset is already subset-scoped; no post-hoc intersect.
        let subset_failover = self.failover_enabled_for_subset(subset_name);
        let subset_healthy = self.compute_health_bitset_for_indices_with_locality(
            health,
            subset_target_indices,
            self.locality_lb.as_ref(),
            subset_failover,
        );

        if subset_healthy.is_empty() {
            return None;
        }

        let subset_scope = bitset_for_indices(subset_target_indices);
        let (subset_healthy, degraded) = self.preferred_locality_bitset(
            &subset_healthy,
            &subset_scope,
            self.locality_lb.as_ref(),
            subset_failover,
        );
        self.select_with_bitset_using(
            ctx_key,
            &subset_healthy,
            algorithm,
            &self.rr_counter,
            wrr_state,
            hash_ring,
            self.locality_lb.as_ref(),
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: degraded,
        })
    }

    /// Select a target using a per-port override when one exists for `port`.
    /// Missing port state falls back to the upstream-level selector.
    pub fn select_for_port(
        &self,
        ctx_key: &str,
        port: u16,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let Some(port_state) = self.port_overrides.get(&port) else {
            return self.select(ctx_key, health);
        };
        let n = self.targets.len();
        if n == 0 || port_state.target_indices.is_empty() {
            return None;
        }

        if n > MAX_BITSET_TARGETS {
            return self.select_port_vec_fallback(ctx_key, port_state, health);
        }

        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let port_healthy = self.compute_health_bitset_for_indices_with_locality(
            health,
            &port_state.target_indices,
            port_locality,
            port_state.failover_enabled,
        );

        let port_scope = bitset_for_indices(&port_state.target_indices);
        if port_healthy.is_empty() {
            let (all_port_targets, _) = self.preferred_locality_bitset(
                &port_scope,
                &port_scope,
                port_locality,
                port_state.failover_enabled,
            );
            return self
                .select_with_bitset_using(
                    ctx_key,
                    &all_port_targets,
                    port_state.algorithm,
                    &port_state.rr_counter,
                    &port_state.wrr_state,
                    &port_state.hash_ring,
                    port_locality,
                )
                .map(|target| TargetSelection {
                    target,
                    is_fallback: true,
                });
        }

        let (port_healthy, degraded) = self.preferred_locality_bitset(
            &port_healthy,
            &port_scope,
            port_locality,
            port_state.failover_enabled,
        );
        self.select_with_bitset_using(
            ctx_key,
            &port_healthy,
            port_state.algorithm,
            &port_state.rr_counter,
            &port_state.wrr_state,
            &port_state.hash_ring,
            port_locality,
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: degraded,
        })
    }

    /// Port-lane variant of [`Self::select_matching_family`].
    ///
    /// Uses the same per-port algorithm, counters, weights, hash ring, and
    /// locality/failover state as [`Self::select_for_port`], intersected with
    /// destination-family eligibility. Missing port state falls back to the
    /// upstream-level family selector.
    pub fn select_for_port_matching_family(
        &self,
        ctx_key: &str,
        port: u16,
        health: Option<&HealthContext<'_>>,
        destination: IpAddr,
    ) -> Option<TargetSelection> {
        let Some(port_state) = self.port_overrides.get(&port) else {
            return self.select_matching_family(ctx_key, health, destination);
        };
        let n = self.targets.len();
        if n == 0 || port_state.target_indices.is_empty() {
            return None;
        }

        if n > MAX_BITSET_TARGETS {
            return self.select_port_matching_family_vec_fallback(
                ctx_key,
                port_state,
                health,
                destination,
            );
        }

        let family_scope = self.family_eligibility_bitset(destination);
        if family_scope.is_empty() {
            return None;
        }
        let port_scope = bitset_for_indices(&port_state.target_indices);
        let scope = port_scope.intersect(&family_scope);
        if scope.is_empty() {
            return None;
        }

        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let port_healthy = self.compute_health_bitset_for_mask_with_locality(
            health,
            &scope,
            port_locality,
            port_state.failover_enabled,
        );

        if port_healthy.is_empty() {
            let (all_port_targets, _) = self.preferred_locality_bitset(
                &scope,
                &scope,
                port_locality,
                port_state.failover_enabled,
            );
            return self
                .select_with_bitset_using(
                    ctx_key,
                    &all_port_targets,
                    port_state.algorithm,
                    &port_state.rr_counter,
                    &port_state.wrr_state,
                    &port_state.hash_ring,
                    port_locality,
                )
                .map(|target| TargetSelection {
                    target,
                    is_fallback: true,
                });
        }

        let (port_healthy, degraded) = self.preferred_locality_bitset(
            &port_healthy,
            &scope,
            port_locality,
            port_state.failover_enabled,
        );
        self.select_with_bitset_using(
            ctx_key,
            &port_healthy,
            port_state.algorithm,
            &port_state.rr_counter,
            &port_state.wrr_state,
            &port_state.hash_ring,
            port_locality,
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: degraded,
        })
    }

    /// Select a target from a named subset using a per-port override when one
    /// exists for `port`. Unknown, empty, or fully unhealthy subset/port
    /// intersections return `None`, matching `select_from_subset`.
    pub fn select_for_port_from_subset(
        &self,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let Some(port_state) = self.port_overrides.get(&port) else {
            return self.select_from_subset(ctx_key, subset_name, health);
        };
        let n = self.targets.len();
        if n == 0 || port_state.target_indices.is_empty() {
            return None;
        }
        let subset_target_indices = match self.subset_indices.get(subset_name) {
            Some(indices) if !indices.is_empty() => indices,
            Some(_) => return None,
            None => return None,
        };

        if n > MAX_BITSET_TARGETS {
            return self.select_port_subset_vec_fallback(
                ctx_key,
                port_state,
                subset_name,
                subset_target_indices,
                health,
            );
        }

        // The candidate pool for a port+subset dispatch is subset∩port, so the
        // ejection cap must be sized against that intersection — not the whole
        // port (which would over-count the denominator and keep too many
        // subset∩port targets ejected). Build the intersection as an alloc-free
        // stack `u128` mask (no per-request `Vec`); the returned bitset is
        // already scoped to it, so no post-hoc subset mask is needed.
        let intersection = self.subset_port_mask(subset_target_indices, &port_state.target_indices);
        if intersection.is_empty() {
            return None;
        }
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let port_subset_failover = self.failover_enabled_for_port_subset(port_state, subset_name);
        let port_subset_healthy = self.compute_health_bitset_for_mask_with_locality(
            health,
            &intersection,
            port_locality,
            port_subset_failover,
        );

        if port_subset_healthy.is_empty() {
            return None;
        }

        let (port_subset_healthy, degraded) = self.preferred_locality_bitset(
            &port_subset_healthy,
            &intersection,
            port_locality,
            port_subset_failover,
        );
        self.select_with_bitset_using(
            ctx_key,
            &port_subset_healthy,
            self.port_subset_algorithm(port_state, subset_name),
            self.port_subset_rr_counter(port_state),
            self.port_subset_wrr_state(port_state, subset_name),
            self.port_subset_hash_ring(port_state, subset_name),
            port_locality,
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: degraded,
        })
    }

    fn select_port_vec_fallback(
        &self,
        ctx_key: &str,
        port_state: &PortLbState,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let mut candidates = self.healthy_targets_vec_for_indices_with_locality(
            health,
            &port_state.target_indices,
            port_locality,
            port_state.failover_enabled,
        );
        let is_fallback = candidates.is_empty();
        if is_fallback {
            candidates = port_state
                .target_indices
                .iter()
                .map(|&idx| (idx, &self.targets[idx]))
                .collect();
        }
        let (candidates, degraded) = self.preferred_locality_candidates(
            candidates,
            &port_state.target_indices,
            port_locality,
            port_state.failover_enabled,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &candidates,
            port_state.algorithm,
            &port_state.rr_counter,
            &port_state.wrr_state,
            &port_state.hash_ring,
            port_locality,
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: is_fallback || degraded,
        })
    }

    fn select_matching_family_vec_fallback(
        &self,
        ctx_key: &str,
        health: Option<&HealthContext<'_>>,
        destination: IpAddr,
    ) -> Option<TargetSelection> {
        let scope_indices = self.family_eligibility_indices(destination);
        if scope_indices.is_empty() {
            return None;
        }
        let healthy = self.healthy_targets_vec_for_indices(health, &scope_indices);
        if healthy.is_empty() {
            let all: Vec<(usize, &Arc<UpstreamTarget>)> = scope_indices
                .iter()
                .copied()
                .filter_map(|idx| self.targets.get(idx).map(|target| (idx, target)))
                .collect();
            let (all, _) = self.preferred_locality_candidates(
                all,
                &scope_indices,
                self.locality_lb.as_ref(),
                self.failover_enabled,
            );
            return self
                .select_from_candidates_vec(ctx_key, &all)
                .map(|target| TargetSelection {
                    target,
                    is_fallback: true,
                });
        }
        let (healthy, degraded) = self.preferred_locality_candidates(
            healthy,
            &scope_indices,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        );
        self.select_from_candidates_vec(ctx_key, &healthy)
            .map(|target| TargetSelection {
                target,
                is_fallback: degraded,
            })
    }

    fn select_port_matching_family_vec_fallback(
        &self,
        ctx_key: &str,
        port_state: &PortLbState,
        health: Option<&HealthContext<'_>>,
        destination: IpAddr,
    ) -> Option<TargetSelection> {
        let family_indices = self.family_eligibility_indices(destination);
        if family_indices.is_empty() {
            return None;
        }
        let scope_indices =
            self.subset_port_intersection_vec(&port_state.target_indices, &family_indices);
        if scope_indices.is_empty() {
            return None;
        }
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let mut candidates = self.healthy_targets_vec_for_indices_with_locality(
            health,
            &scope_indices,
            port_locality,
            port_state.failover_enabled,
        );
        let is_fallback = candidates.is_empty();
        if is_fallback {
            candidates = scope_indices
                .iter()
                .copied()
                .filter_map(|idx| self.targets.get(idx).map(|target| (idx, target)))
                .collect();
        }
        let (candidates, degraded) = self.preferred_locality_candidates(
            candidates,
            &scope_indices,
            port_locality,
            port_state.failover_enabled,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &candidates,
            port_state.algorithm,
            &port_state.rr_counter,
            &port_state.wrr_state,
            &port_state.hash_ring,
            port_locality,
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: is_fallback || degraded,
        })
    }

    fn select_port_subset_vec_fallback(
        &self,
        ctx_key: &str,
        port_state: &PortLbState,
        subset_name: &str,
        subset_indices: &[usize],
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        // Cap against subset∩port (mirrors the bitset path), not the whole port.
        let intersection =
            self.subset_port_intersection_vec(subset_indices, &port_state.target_indices);
        if intersection.is_empty() {
            return None;
        }
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let port_subset_failover = self.failover_enabled_for_port_subset(port_state, subset_name);
        let candidates = self.healthy_targets_vec_for_indices_with_locality(
            health,
            &intersection,
            port_locality,
            port_subset_failover,
        );
        if candidates.is_empty() {
            return None;
        }
        let (candidates, degraded) = self.preferred_locality_candidates(
            candidates,
            &intersection,
            port_locality,
            port_subset_failover,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &candidates,
            self.port_subset_algorithm(port_state, subset_name),
            self.port_subset_rr_counter(port_state),
            self.port_subset_wrr_state(port_state, subset_name),
            self.port_subset_hash_ring(port_state, subset_name),
            port_locality,
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: degraded,
        })
    }

    /// Vec-based subset selection fallback for >128 targets.
    fn select_subset_vec_fallback(
        &self,
        ctx_key: &str,
        subset_name: &str,
        subset_indices: &[usize],
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        // Scope the ejection cap to the subset candidate pool (mirrors the
        // bitset path's `compute_health_bitset_for_indices`): cap against the
        // subset target count, not the full upstream.
        let subset_failover = self.failover_enabled_for_subset(subset_name);
        let subset_healthy = self.healthy_targets_vec_for_indices_with_locality(
            health,
            subset_indices,
            self.locality_lb.as_ref(),
            subset_failover,
        );

        if subset_healthy.is_empty() {
            return None;
        }
        let (subset_healthy, degraded) = self.preferred_locality_candidates(
            subset_healthy,
            subset_indices,
            self.locality_lb.as_ref(),
            subset_failover,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &subset_healthy,
            self.subset_algorithm(subset_name),
            &self.rr_counter,
            self.subset_wrr_state(subset_name),
            self.subset_hash_ring(subset_name),
            self.locality_lb.as_ref(),
        )
        .map(|target| TargetSelection {
            target,
            is_fallback: degraded,
        })
    }

    #[inline]
    fn subset_algorithm(&self, subset_name: &str) -> LoadBalancerAlgorithm {
        self.subset_algorithms
            .get(subset_name)
            .copied()
            .unwrap_or(self.algorithm)
    }

    #[inline]
    fn failover_enabled_for_subset(&self, subset_name: &str) -> bool {
        self.failover_enabled || self.subset_failover_enabled.contains(subset_name)
    }

    #[inline]
    fn failover_enabled_for_port_subset(
        &self,
        port_state: &PortLbState,
        subset_name: &str,
    ) -> bool {
        port_state.failover_enabled || self.failover_enabled_for_subset(subset_name)
    }

    #[inline]
    fn hash_on_strategy_for_subset(&self, subset_name: &str) -> HashOnStrategy {
        self.subset_hash_on_strategies
            .get(subset_name)
            .cloned()
            .unwrap_or_else(|| self.hash_on_strategy.clone())
    }

    #[inline]
    fn hash_on_strategy_for_selection(
        &self,
        port: Option<u16>,
        subset_name: Option<&str>,
    ) -> HashOnStrategy {
        if let Some(port) = port
            && let Some(state) = self.port_overrides.get(&port)
        {
            if state.algorithm_overridden || subset_name.is_none() {
                return state.hash_on_strategy.clone();
            }
            if let Some(subset_name) = subset_name
                && self.subset_algorithm(subset_name) == LoadBalancerAlgorithm::ConsistentHashing
                && let Some(strategy) = &state.hash_on_override_strategy
            {
                return strategy.clone();
            }
        }
        if let Some(subset_name) = subset_name {
            return self.hash_on_strategy_for_subset(subset_name);
        }
        self.hash_on_strategy.clone()
    }

    /// Resolve the effective algorithm a selection for `(port_override, subset)`
    /// would use, with the SAME precedence as the `select*` family: an explicit
    /// per-port algorithm wins over a subset override, which wins over the
    /// upstream-level algorithm. Port overrides that only carry non-algorithm
    /// policy (for example locality) keep the subset algorithm while scoping the
    /// candidate/locality lane to the port. Used by `select_upstream_target` to
    /// decide whether to attempt PASSTHROUGH orig-dst matching before dispatching.
    #[inline]
    pub fn effective_algorithm(
        &self,
        port: Option<u16>,
        subset_name: Option<&str>,
    ) -> LoadBalancerAlgorithm {
        if let Some(p) = port
            && let Some(port_state) = self.port_overrides.get(&p)
            && (port_state.algorithm_overridden || subset_name.is_none())
        {
            return port_state.algorithm;
        }
        match subset_name {
            Some(name) => self.subset_algorithm(name),
            None => self.algorithm,
        }
    }

    #[inline]
    fn port_subset_algorithm(
        &self,
        port_state: &PortLbState,
        subset_name: &str,
    ) -> LoadBalancerAlgorithm {
        if port_state.algorithm_overridden {
            port_state.algorithm
        } else {
            self.subset_algorithm(subset_name)
        }
    }

    #[inline]
    fn port_subset_rr_counter<'a>(
        &'a self,
        port_state: &'a PortLbState,
    ) -> &'a SelectionCounterShards {
        if port_state.algorithm_overridden {
            &port_state.rr_counter
        } else {
            &self.rr_counter
        }
    }

    #[inline]
    fn port_subset_wrr_state<'a>(
        &'a self,
        port_state: &'a PortLbState,
        subset_name: &str,
    ) -> &'a WrrLaneState {
        if port_state.algorithm_overridden {
            &port_state.wrr_state
        } else {
            self.subset_wrr_state(subset_name)
        }
    }

    #[inline]
    fn port_subset_hash_ring<'a>(
        &'a self,
        port_state: &'a PortLbState,
        subset_name: &str,
    ) -> &'a HashRing {
        if port_state.algorithm_overridden {
            &port_state.hash_ring
        } else {
            self.subset_hash_ring(subset_name)
        }
    }

    #[inline]
    fn subset_wrr_state(&self, subset_name: &str) -> &WrrLaneState {
        self.subset_wrr_state
            .get(subset_name)
            .unwrap_or(&self.wrr_state)
    }

    #[inline]
    fn subset_hash_ring(&self, subset_name: &str) -> &HashRing {
        self.subset_hash_rings
            .get(subset_name)
            .unwrap_or(&self.hash_ring)
    }

    #[inline]
    fn has_port_override_state(&self, port: u16) -> bool {
        self.port_overrides.contains_key(&port)
    }

    /// Dispatch to the algorithm-specific selector using a pre-computed bitset.
    /// No heap allocation on any code path.
    fn select_with_bitset(
        &self,
        ctx_key: &str,
        healthy: &HealthBitset,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_with_bitset_using(
            ctx_key,
            healthy,
            self.algorithm,
            &self.rr_counter,
            &self.wrr_state,
            &self.hash_ring,
            self.locality_lb.as_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn select_with_bitset_using(
        &self,
        ctx_key: &str,
        healthy: &HealthBitset,
        algorithm: LoadBalancerAlgorithm,
        rr_counter: &SelectionCounterShards,
        wrr_state: &WrrLaneState,
        hash_ring: &HashRing,
        locality_lb: Option<&LocalityLbState>,
    ) -> Option<Arc<UpstreamTarget>> {
        if healthy.is_empty() {
            return None;
        }
        let distributed;
        let healthy = if let Some(mask) =
            self.distribute_group_bitset(healthy, ctx_key, algorithm, locality_lb)
        {
            distributed = mask;
            &distributed
        } else {
            healthy
        };
        let all = healthy.is_all(self.targets.len());
        match algorithm {
            // `Passthrough` reaches the balancer only as the fallback after the
            // request path's orig-dst match missed; behave as round-robin.
            LoadBalancerAlgorithm::RoundRobin | LoadBalancerAlgorithm::Passthrough => {
                let idx = selection_counter_ticket(rr_counter) as usize;
                let target_idx = if all {
                    idx % self.targets.len()
                } else {
                    healthy.nth_set_bit(idx)
                };
                Some(Arc::clone(&self.targets[target_idx]))
            }
            LoadBalancerAlgorithm::Random => {
                let idx = selection_counter_ticket(rr_counter);
                let hash = golden_ratio_hash(idx) as usize;
                let target_idx = if all {
                    hash % self.targets.len()
                } else {
                    healthy.nth_set_bit(hash)
                };
                Some(Arc::clone(&self.targets[target_idx]))
            }
            LoadBalancerAlgorithm::WeightedRoundRobin => self.select_wrr_bitset(healthy, wrr_state),
            LoadBalancerAlgorithm::LeastConnections => {
                self.select_least_connections_bitset(healthy)
            }
            LoadBalancerAlgorithm::LeastLatency => {
                self.select_least_latency_bitset(healthy, rr_counter)
            }
            LoadBalancerAlgorithm::ConsistentHashing => {
                self.select_consistent_hash_bitset_with_ring(ctx_key, healthy, hash_ring)
            }
        }
    }

    /// Vec-based fallback for select() when targets.len() > MAX_BITSET_TARGETS.
    fn select_vec_fallback(
        &self,
        ctx_key: &str,
        health: Option<&HealthContext<'_>>,
    ) -> Option<TargetSelection> {
        let scope_indices: &[usize] = &self.all_indices;
        let healthy = self.healthy_targets_vec(health);
        if healthy.is_empty() {
            let all: Vec<(usize, &Arc<UpstreamTarget>)> = self.targets.iter().enumerate().collect();
            let (all, _) = self.preferred_locality_candidates(
                all,
                scope_indices,
                self.locality_lb.as_ref(),
                self.failover_enabled,
            );
            return self
                .select_from_candidates_vec(ctx_key, &all)
                .map(|target| TargetSelection {
                    target,
                    is_fallback: true,
                });
        }
        let (healthy, degraded) = self.preferred_locality_candidates(
            healthy,
            scope_indices,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        );
        self.select_from_candidates_vec(ctx_key, &healthy)
            .map(|target| TargetSelection {
                target,
                is_fallback: degraded,
            })
    }

    /// Vec-based algorithm dispatch (fallback for >128 targets).
    fn select_from_candidates_vec(
        &self,
        ctx_key: &str,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_from_candidates_vec_using(
            ctx_key,
            candidates,
            self.algorithm,
            &self.rr_counter,
            &self.wrr_state,
            &self.hash_ring,
            self.locality_lb.as_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn select_from_candidates_vec_using(
        &self,
        ctx_key: &str,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        algorithm: LoadBalancerAlgorithm,
        rr_counter: &SelectionCounterShards,
        wrr_state: &WrrLaneState,
        hash_ring: &HashRing,
        locality_lb: Option<&LocalityLbState>,
    ) -> Option<Arc<UpstreamTarget>> {
        if candidates.is_empty() {
            return None;
        }
        let distributed;
        let candidates = if let Some(masked) =
            self.distribute_group_candidates(candidates, ctx_key, algorithm, locality_lb)
        {
            distributed = masked;
            distributed.as_slice()
        } else {
            candidates
        };
        match algorithm {
            // `Passthrough` reaches the balancer only as the round-robin
            // fallback after the request path's orig-dst match missed.
            LoadBalancerAlgorithm::RoundRobin | LoadBalancerAlgorithm::Passthrough => {
                let idx = selection_counter_ticket(rr_counter) as usize;
                Some(Arc::clone(candidates[idx % candidates.len()].1))
            }
            LoadBalancerAlgorithm::Random => {
                let idx = selection_counter_ticket(rr_counter);
                let hash = golden_ratio_hash(idx) as usize;
                Some(Arc::clone(candidates[hash % candidates.len()].1))
            }
            LoadBalancerAlgorithm::WeightedRoundRobin => self.select_wrr_vec(candidates, wrr_state),
            LoadBalancerAlgorithm::LeastConnections => {
                self.select_least_connections_vec(candidates)
            }
            LoadBalancerAlgorithm::LeastLatency => {
                self.select_least_latency_vec(candidates, rr_counter)
            }
            LoadBalancerAlgorithm::ConsistentHashing => {
                self.select_consistent_hash_vec_with_ring(ctx_key, candidates, hash_ring)
            }
        }
    }

    /// Resolve the `(port, subset)` candidate-pool index slices a
    /// direct-selection path must stay inside, mirroring the scoping the
    /// `select*` family applies.
    ///
    /// Returns `(subset_indices, port_indices)`; `None` in a slot means "not
    /// scoped by that dimension". Returns the outer `None` when a subset was
    /// named but is unknown/empty — that pool has no candidates at all.
    #[inline]
    fn candidate_pool_indices(
        &self,
        port: Option<u16>,
        subset_name: Option<&str>,
    ) -> Option<CandidatePoolIndices<'_>> {
        let port_indices = port
            .and_then(|p| self.port_overrides.get(&p))
            .map(|ps| ps.target_indices.as_slice());
        let subset_indices = subset_name.and_then(|name| {
            self.subset_indices
                .get(name)
                .filter(|indices| !indices.is_empty())
                .map(Vec::as_slice)
        });
        if subset_name.is_some() && subset_indices.is_none() {
            return None;
        }
        Some((subset_indices, port_indices))
    }

    /// The currently healthy members of the given candidate pool.
    ///
    /// Health (active + passive) is computed over the SAME pool the
    /// load-balanced path would select from, so the passive
    /// `max_ejection_percent` cap is sized against THAT pool — mirroring
    /// `select_from_subset` / `select_for_port` / `select_for_port_from_subset`.
    /// Scoping the match to the pool but the cap to the whole upstream would let
    /// ejections OUTSIDE the pool dilute the cap and wrongly readmit (or keep
    /// ejected) the matched target, contrary to the outlier policy. The Vec path
    /// covers the rare >128-target pool the bitset can't represent.
    fn healthy_in_pool(
        &self,
        port: Option<u16>,
        subset_name: Option<&str>,
        subset_indices: Option<&[usize]>,
        port_indices: Option<&[usize]>,
        health: Option<&HealthContext<'_>>,
    ) -> HealthyPool<'_> {
        let port_state = port.and_then(|p| self.port_overrides.get(&p));
        let locality_lb = port_state
            .and_then(|ps| ps.locality_lb.as_ref())
            .or(self.locality_lb.as_ref());
        let failover_enabled = match (port_state, subset_name) {
            (Some(ps), Some(sub)) => self.failover_enabled_for_port_subset(ps, sub),
            (Some(ps), None) => ps.failover_enabled,
            (None, Some(sub)) => self.failover_enabled_for_subset(sub),
            (None, None) => self.failover_enabled,
        };
        if self.targets.len() > MAX_BITSET_TARGETS {
            // >128 targets: cap and priority-aware panic floor against the
            // candidate-pool index set with the effective lane's locality.
            HealthyPool::Indices(match (subset_indices, port_indices) {
                (Some(s), Some(p)) => {
                    let intersection = self.subset_port_intersection_vec(s, p);
                    self.healthy_targets_vec_for_indices_with_locality(
                        health,
                        &intersection,
                        locality_lb,
                        failover_enabled,
                    )
                }
                (Some(indices), None) | (None, Some(indices)) => self
                    .healthy_targets_vec_for_indices_with_locality(
                        health,
                        indices,
                        locality_lb,
                        failover_enabled,
                    ),
                (None, None) => self.healthy_targets_vec(health),
            })
        } else {
            // ≤128 targets: cap and priority-aware panic floor against the
            // candidate-pool bitset/mask (alloc-free stack `u128`s).
            HealthyPool::Bitset(match (subset_indices, port_indices) {
                (Some(s), Some(p)) => {
                    let intersection = self.subset_port_mask(s, p);
                    self.compute_health_bitset_for_mask_with_locality(
                        health,
                        &intersection,
                        locality_lb,
                        failover_enabled,
                    )
                }
                (Some(indices), None) | (None, Some(indices)) => self
                    .compute_health_bitset_for_indices_with_locality(
                        health,
                        indices,
                        locality_lb,
                        failover_enabled,
                    ),
                (None, None) => self.compute_health_bitset(health),
            })
        }
    }

    /// Every configured target whose endpoint is `host:port`, in config order
    /// and regardless of the pool a route is confined to. One endpoint can be
    /// listed more than once (different subsets, weights, localities, or
    /// policy lanes).
    pub(crate) fn targets_named<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> impl Iterator<Item = (usize, &'a Arc<UpstreamTarget>)> + 'a {
        self.targets.iter().enumerate().filter(move |(_, target)| {
            target.port == port && target.host.eq_ignore_ascii_case(host)
        })
    }

    /// Every place that [`Departures`] follows.
    fn pool_members(&self) -> impl Iterator<Item = PoolMember> + '_ {
        let member = |subset: Option<&String>, target: &UpstreamTarget| {
            (
                subset.cloned(),
                target.host.to_ascii_lowercase(),
                target.port,
            )
        };
        let whole = self.targets.iter().map(move |target| member(None, target));
        let subsets = self.subset_indices.iter().flat_map(move |(name, indices)| {
            indices
                .iter()
                .map(move |&index| member(Some(name), &self.targets[index]))
        });
        whole.chain(subsets)
    }

    /// The number of the target's latest departure from `subset`, or from the
    /// whole upstream, if it left a short time ago and is not back. See
    /// [`Departures`].
    pub(crate) fn departure_of(&self, subset: Option<&str>, host: &str, port: u16) -> Option<u64> {
        self.departures
            .0
            .get(&(subset.map(str::to_owned), host.to_ascii_lowercase(), port))
            .map(|(number, _)| *number)
    }

    /// Resolve a CLIENT-NAMED `host:port` inside the `(port lane, subset)`
    /// candidate pool ordinary selection on the same route draws from.
    ///
    /// This is the membership counterpart of the `select*` family for
    /// protocols whose client names the destination (RFC 9298 CONNECT-UDP): no
    /// cursor advances and nothing is balanced, but a target no selection on
    /// the route could return is never reported as a member. The pool comes
    /// from [`Self::candidate_pool_indices`], so subset membership is the
    /// precomputed index and an unknown or empty subset has no members.
    ///
    /// `health: Some` additionally applies the health and RFC 2782 SRV-tier
    /// eligibility of that same pool, including its all-unhealthy behavior: an
    /// upstream-wide or port-lane pool degrades to every member, while a subset
    /// with no healthy member yields none. `health: None` answers membership
    /// alone.
    ///
    /// Locality preference is not applied, exactly as in [`Self::select_sticky`]
    /// and [`Self::select_passthrough`].
    pub(crate) fn resolve_named_target(
        &self,
        host: &str,
        port: u16,
        policy_port: Option<u16>,
        subset_name: Option<&str>,
        health: Option<&HealthContext<'_>>,
    ) -> NamedTarget {
        let Some((subset_indices, port_indices)) =
            self.candidate_pool_indices(policy_port, subset_name)
        else {
            return NamedTarget::NotInPool;
        };
        let mut members = self
            .targets_named(host, port)
            .filter(|(idx, _)| {
                port_indices.is_none_or(|p| p.contains(idx))
                    && subset_indices.is_none_or(|s| s.contains(idx))
            })
            .peekable();
        let Some(&(_, first_member)) = members.peek() else {
            return NamedTarget::NotInPool;
        };
        if health.is_none() {
            return NamedTarget::Eligible(Arc::clone(first_member));
        }
        let healthy = self.healthy_in_pool(
            policy_port,
            subset_name,
            subset_indices,
            port_indices,
            health,
        );
        if healthy.is_empty() && subset_name.is_none() {
            return NamedTarget::Eligible(Arc::clone(first_member));
        }
        members
            .find(|(idx, _)| healthy.contains(*idx))
            .map_or(NamedTarget::NotEligible, |(_, target)| {
                NamedTarget::Eligible(Arc::clone(target))
            })
    }

    /// Gateway API session persistence: resolve an opaque sticky-session token
    /// back to the EXACT backend target that minted it.
    ///
    /// This is the read side of [`sticky_session_token`]. The write side runs
    /// once, on the initial response, against the target that actually served
    /// it; this side must therefore never "re-derive" a target by hashing —
    /// hashing an opaque token through the consistent-hash ring has no reason
    /// to reproduce the selected backend, which is exactly the defect this
    /// replaces.
    ///
    /// Every safety property of ordinary selection still applies:
    ///
    /// - the token is validated at the boundary ([`is_sticky_session_token`])
    ///   with bounded work before it ever reaches the index;
    /// - an unknown token — malformed, foreign-scope (minted for another
    ///   route/service/namespace/policy, therefore another upstream identity),
    ///   or stale after the backend was removed — simply misses the map;
    /// - a resolved target is still gated on `(subset ∩ port)` pool membership
    ///   and on active + passive health, so a pinned client can never be sent
    ///   to an ejected, removed, out-of-subset, or wrong-port endpoint.
    ///
    /// `None` means "no usable binding": the caller falls back to ordinary
    /// load-balanced selection and mints a fresh cookie. Nothing about
    /// TLS, authorization, retry, or connection-limit handling is bypassed —
    /// this only chooses which pool member to dial.
    ///
    /// Locality preference is deliberately not re-applied, exactly as in
    /// [`Self::select_passthrough`]: an established session names one concrete
    /// endpoint, and re-running locality weighting would either be a no-op or
    /// break the persistence contract. The endpoint is still health- and
    /// pool-gated, so an unreachable one falls back and re-selects with full
    /// locality preference.
    ///
    /// Hot path: one hash-map probe plus the same pool/health validation
    /// passthrough already performs. No allocation, no target scan.
    pub fn select_sticky(
        &self,
        token: &str,
        port: Option<u16>,
        subset_name: Option<&str>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        if self.sticky_token_index.is_empty() || !is_sticky_session_token(token) {
            return None;
        }
        let idx = *self.sticky_token_index.get(token)?;
        let (subset_indices, port_indices) = self.candidate_pool_indices(port, subset_name)?;
        if !port_indices.is_none_or(|p| p.contains(&idx))
            || !subset_indices.is_none_or(|s| s.contains(&idx))
        {
            return None;
        }
        if !self
            .healthy_in_pool(port, subset_name, subset_indices, port_indices, health)
            .contains(idx)
        {
            return None;
        }
        Some(Arc::clone(&self.targets[idx]))
    }

    /// Map a DIALED / served target onto the CONFIGURED selection identity this
    /// balancer was built from.
    ///
    /// Selection usually hands the dispatch path the configured entry itself.
    /// For a WILDCARD-hosted upstream it does not: mesh egress wildcard
    /// `ServiceEntry`s (and any wildcard-hosted upstream) configure
    /// `host: "*.example.com"`, and
    /// [`crate::proxy::backend_dispatch::concretize_wildcard_target_for_request`]
    /// clones that entry per request with `host` replaced by the matched request
    /// authority, because the dial, DNS resolution, and SNI must use the
    /// concrete name.
    ///
    /// The dial target and the configured selection identity are therefore
    /// different things. This seam is shared by:
    ///
    /// - sticky cookie minting: the cookie names the configured entry that
    ///   [`Self::select_sticky`] can hand back on the next request (then
    ///   re-concretized for its own dial);
    /// - retry exclusion: `select_next_*` walks the configured target set, so a
    ///   just-tried dial clone must be reconciled before exclusion or the
    ///   wildcard entry is selected again.
    ///
    /// Correctness must not depend on whether the upstream mints sticky cookies;
    /// [`Self::has_wildcard_host_target`] is independent of that.
    ///
    /// Resolution order inside one upstream scope:
    ///
    /// 1. A configured target with the SAME FULL identity, including `host`,
    ///    wins. A concrete target that is genuinely configured keeps its own
    ///    binding, so a session pinned to it stays pinned to that host no matter
    ///    what authority the client sends later.
    /// 2. Otherwise the first configured WILDCARD target that matches the served
    ///    host and is identical in every other identity field
    ///    (`port`, `service_port_policy_key`, `tags`, `locality`, `path`) is the
    ///    origin. Matching on host alone would collapse two `backendRefs` that
    ///    share a wildcard suffix but name different Services or policy lanes,
    ///    so it is the full field set minus `host`, exactly as concretization
    ///    rewrites `host` and nothing else. Ties (two configured wildcards that
    ///    match the same authority and are otherwise identical) resolve to the
    ///    first in config order — deterministic, and safe for the same reason
    ///    the index collapses identical entries first-index-wins: such targets
    ///    dial the same endpoint under the same policy.
    /// 3. Otherwise the served target is returned unchanged. Sticky minting then
    ///    uses it verbatim, so an authority that matched no configured wildcard
    ///    is never handed another target's binding.
    ///
    /// Bounded and allocation-free on the ordinary path: an all-concrete
    /// upstream returns immediately on a precomputed boolean. The small
    /// configured-target scan runs only for wildcard upstreams, and only when
    /// sticky minting or retry selection needs the mapping — never on the
    /// no-retry hot path for all-concrete upstreams.
    #[inline]
    pub fn configured_sticky_identity_target<'a>(
        &'a self,
        served_target: &'a UpstreamTarget,
    ) -> &'a UpstreamTarget {
        // `*.` on the served host means concretization did NOT apply (the
        // request authority did not match), so the served target is already the
        // configured one.
        if !self.has_wildcard_host_target || served_target.host.starts_with("*.") {
            return served_target;
        }
        let mut wildcard_origin: Option<&'a UpstreamTarget> = None;
        for configured in &self.targets {
            if !same_sticky_identity_except_host(configured, served_target) {
                continue;
            }
            if configured.host == served_target.host {
                return configured.as_ref();
            }
            if wildcard_origin.is_none()
                && configured.host.starts_with("*.")
                && crate::config::types::wildcard_matches(&configured.host, &served_target.host)
            {
                wildcard_origin = Some(configured.as_ref());
            }
        }
        wildcard_origin.unwrap_or(served_target)
    }

    /// PASSTHROUGH selection: dial the target whose canonical `(IP, port)`
    /// equals the captured original destination, bypassing load balancing
    /// (Istio `loadBalancer.simple=PASSTHROUGH`).
    ///
    /// `port` / `subset_name` scope the candidate pool exactly like the
    /// `select*` family (subset∩port-aware): a passthrough target must be a
    /// member of the same pool a load-balanced selection would have drawn from,
    /// so passthrough composes with subset/port-override routing instead of
    /// reaching past it.
    ///
    /// Returns `Some(target)` only when the orig-dst matches a pool target AND
    /// that target is currently healthy (active + passive). On no match or an
    /// unhealthy match it returns `None`, signalling the caller to fall back to
    /// round-robin — an ejected orig-dst target must not be dialed. The passive
    /// `max_ejection_percent` cap is sized against the SAME candidate pool the
    /// match is scoped to (subset / port / subset∩port), so ejections outside
    /// the pool cannot dilute the cap and readmit/keep-ejected the matched
    /// target against the outlier policy.
    ///
    /// Hot-path clean: a single match scan over the (already small) target set,
    /// no per-request allocation. The orig-dst IP is canonicalized the SAME way
    /// the mesh VIP / by-workload routing keys are (`IpAddr::to_canonical`), so
    /// an IPv4-mapped-IPv6 capture matches an IPv4 target host and vice-versa.
    pub fn select_passthrough(
        &self,
        orig_dst: std::net::SocketAddr,
        port: Option<u16>,
        subset_name: Option<&str>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        if self.targets.is_empty() {
            return None;
        }
        let want_ip = orig_dst.ip().to_canonical();
        let want_port = orig_dst.port();

        // Restrict the candidate pool to the subset∩port the caller would have
        // load-balanced over, so passthrough never escapes subset/port scoping.
        // A named-but-unknown/empty subset has no candidate pool at all.
        let (subset_indices, port_indices) = self.candidate_pool_indices(port, subset_name)?;

        let in_pool = |idx: usize| -> bool {
            port_indices.is_none_or(|p| p.contains(&idx))
                && subset_indices.is_none_or(|s| s.contains(&idx))
        };

        let matched_idx = self.targets.iter().enumerate().find_map(|(idx, t)| {
            if !in_pool(idx) {
                return None;
            }
            if t.port != want_port {
                return None;
            }
            // Targets carry host strings; only an IP-literal host can be an
            // original-destination match (mesh capture dials concrete IPs).
            let host_ip = t.host.parse::<std::net::IpAddr>().ok()?.to_canonical();
            (host_ip == want_ip).then_some(idx)
        })?;

        // Respect active + passive health: never dial an ejected orig-dst
        // target. See `healthy_in_pool` for why the cap is sized against
        // the candidate pool rather than the whole upstream.
        if !self
            .healthy_in_pool(port, subset_name, subset_indices, port_indices, health)
            .contains(matched_idx)
        {
            return None;
        }

        Some(Arc::clone(&self.targets[matched_idx]))
    }

    pub fn select_excluding(
        &self,
        ctx_key: &str,
        exclude: &UpstreamTarget,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_filtered(ctx_key, RetryCandidateFilter::excluding(exclude), health)
    }

    /// Retry-only: apply `filter` (sticky exclusion + optional eligibility)
    /// while building the candidate lane, then select once.
    pub fn select_filtered(
        &self,
        ctx_key: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_with(
            ctx_key,
            filter,
            health,
            RetryExcludeContract::ConfiguredStickyIdentity,
        )
    }

    /// TCP/stream connect-retry exclusion: drop every entry on the effective
    /// `(host, dial port, policy lane)` rather than a single sticky identity.
    pub fn select_excluding_endpoint_lane(
        &self,
        ctx_key: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_with(
            ctx_key,
            filter,
            health,
            RetryExcludeContract::EffectiveEndpointLane,
        )
    }

    fn select_excluding_with(
        &self,
        ctx_key: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        let n = self.targets.len();
        if n == 0 {
            return None;
        }

        // For >128 targets, fall back to Vec-based path.
        if n > MAX_BITSET_TARGETS {
            return self.select_excluding_vec_fallback(ctx_key, filter, health, contract);
        }

        // Drop excluded (previously tried) target(s) from the candidate mask
        // BEFORE sizing the passive ejection cap. Otherwise a readmission
        // budget can be spent on an excluded target, and clearing afterward
        // leaves viable retry candidates ejected.
        let scope = HealthBitset::all(n);
        let (candidate_mask, locality_scope) =
            split_retry_candidate_and_locality_scope_bitset(&self.targets, filter, contract, scope);
        if candidate_mask.is_empty() {
            return None;
        }
        let healthy = self.compute_health_bitset_for_mask(health, &candidate_mask);

        // Strict locality must decide local presence from the unexcluded lane:
        // excluding a previously tried local target for retry must not make a
        // local-containing upstream look remote-only and widen to remote.
        if healthy.is_empty() {
            return None;
        }

        let (healthy, _) = self.preferred_locality_bitset(
            &healthy,
            &locality_scope,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        );
        self.select_with_bitset(ctx_key, &healthy)
    }

    /// Retry-only eligibility-aware selection on a live per-port override lane.
    pub fn select_filtered_for_port(
        &self,
        ctx_key: &str,
        port: u16,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_for_port_with(
            ctx_key,
            port,
            filter,
            health,
            RetryExcludeContract::ConfiguredStickyIdentity,
        )
    }

    pub fn select_excluding_for_port_endpoint_lane(
        &self,
        ctx_key: &str,
        port: u16,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_for_port_with(
            ctx_key,
            port,
            filter,
            health,
            RetryExcludeContract::EffectiveEndpointLane,
        )
    }

    fn select_excluding_for_port_with(
        &self,
        ctx_key: &str,
        port: u16,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        let Some(port_state) = self.port_overrides.get(&port) else {
            return self.select_excluding_with(ctx_key, filter, health, contract);
        };
        let n = self.targets.len();
        if n == 0 || port_state.target_indices.is_empty() {
            return None;
        }

        if n > MAX_BITSET_TARGETS {
            return self
                .select_excluding_port_vec_fallback(ctx_key, port_state, filter, health, contract);
        }

        let scope = bitset_for_indices(&port_state.target_indices);
        let (candidate_mask, locality_scope) =
            split_retry_candidate_and_locality_scope_bitset(&self.targets, filter, contract, scope);
        if candidate_mask.is_empty() {
            return None;
        }
        // Strict locality must decide local presence from the unexcluded port
        // lane; retry exclusion only applies to selectable candidates.
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let healthy = self.compute_health_bitset_for_mask_with_locality(
            health,
            &candidate_mask,
            port_locality,
            port_state.failover_enabled,
        );
        if healthy.is_empty() {
            return None;
        }

        let (healthy, _) = self.preferred_locality_bitset(
            &healthy,
            &locality_scope,
            port_locality,
            port_state.failover_enabled,
        );
        self.select_with_bitset_using(
            ctx_key,
            &healthy,
            port_state.algorithm,
            &port_state.rr_counter,
            &port_state.wrr_state,
            &port_state.hash_ring,
            port_locality,
        )
    }

    /// Retry-only eligibility-aware selection inside a named subset lane.
    pub fn select_filtered_from_subset(
        &self,
        ctx_key: &str,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_from_subset_with(
            ctx_key,
            subset_name,
            filter,
            health,
            RetryExcludeContract::ConfiguredStickyIdentity,
        )
    }

    pub fn select_excluding_from_subset_endpoint_lane(
        &self,
        ctx_key: &str,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_from_subset_with(
            ctx_key,
            subset_name,
            filter,
            health,
            RetryExcludeContract::EffectiveEndpointLane,
        )
    }

    fn select_excluding_from_subset_with(
        &self,
        ctx_key: &str,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        let n = self.targets.len();
        if n == 0 {
            return None;
        }
        let subset_target_indices = match self.subset_indices.get(subset_name) {
            Some(indices) if !indices.is_empty() => indices,
            Some(_) => return None,
            None => return None,
        };

        if n > MAX_BITSET_TARGETS {
            return self.select_excluding_subset_vec_fallback(
                ctx_key,
                subset_name,
                subset_target_indices,
                filter,
                health,
                contract,
            );
        }

        // Drop excluded (previously tried) target(s) from the candidate mask
        // BEFORE sizing the ejection cap, so the cap's denominator and
        // readmission budget evaluate over the actual retry candidates. If an
        // excluded target were the earliest-ejected one, capping first would
        // spend the readmission on it and then clearing it would leave the
        // remaining candidate ejected — wrongly returning None. Building the
        // mask is an alloc-free stack `u128` (no per-request `Vec`).
        let strict_scope = bitset_for_indices(subset_target_indices);
        let (candidate_mask, locality_scope) = split_retry_candidate_and_locality_scope_bitset(
            &self.targets,
            filter,
            contract,
            strict_scope,
        );
        if candidate_mask.is_empty() {
            return None;
        }
        let subset_failover = self.failover_enabled_for_subset(subset_name);
        let subset_healthy = self.compute_health_bitset_for_mask_with_locality(
            health,
            &candidate_mask,
            self.locality_lb.as_ref(),
            subset_failover,
        );

        if subset_healthy.is_empty() {
            return None;
        }

        let (subset_healthy, _) = self.preferred_locality_bitset(
            &subset_healthy,
            &locality_scope,
            self.locality_lb.as_ref(),
            subset_failover,
        );
        self.select_with_bitset_using(
            ctx_key,
            &subset_healthy,
            self.subset_algorithm(subset_name),
            &self.rr_counter,
            self.subset_wrr_state(subset_name),
            self.subset_hash_ring(subset_name),
            self.locality_lb.as_ref(),
        )
    }

    /// Retry-only eligibility-aware selection on a live per-port × subset lane.
    pub fn select_filtered_for_port_from_subset(
        &self,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_for_port_from_subset_with(
            ctx_key,
            port,
            subset_name,
            filter,
            health,
            RetryExcludeContract::ConfiguredStickyIdentity,
        )
    }

    pub fn select_excluding_for_port_from_subset_endpoint_lane(
        &self,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_excluding_for_port_from_subset_with(
            ctx_key,
            port,
            subset_name,
            filter,
            health,
            RetryExcludeContract::EffectiveEndpointLane,
        )
    }

    fn select_excluding_for_port_from_subset_with(
        &self,
        ctx_key: &str,
        port: u16,
        subset_name: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        let Some(port_state) = self.port_overrides.get(&port) else {
            return self.select_excluding_from_subset_with(
                ctx_key,
                subset_name,
                filter,
                health,
                contract,
            );
        };
        let n = self.targets.len();
        if n == 0 || port_state.target_indices.is_empty() {
            return None;
        }
        let subset_target_indices = match self.subset_indices.get(subset_name) {
            Some(indices) if !indices.is_empty() => indices,
            Some(_) => return None,
            None => return None,
        };

        if n > MAX_BITSET_TARGETS {
            return self.select_excluding_port_subset_vec_fallback(
                ctx_key,
                port_state,
                subset_name,
                subset_target_indices,
                filter,
                contract,
                health,
            );
        }

        // Build the subset∩port candidate mask alloc-free (stack `u128`) and
        // drop excluded (previously tried) target(s) from it BEFORE sizing the
        // ejection cap, so the cap's denominator and readmission budget evaluate
        // over the actual retry candidates rather than spending the budget on
        // an excluded target (see `select_filtered_from_subset`).
        let strict_scope = self.subset_port_mask(subset_target_indices, &port_state.target_indices);
        let (candidate_mask, locality_scope) = split_retry_candidate_and_locality_scope_bitset(
            &self.targets,
            filter,
            contract,
            strict_scope,
        );
        if candidate_mask.is_empty() {
            return None;
        }
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let port_subset_failover = self.failover_enabled_for_port_subset(port_state, subset_name);
        let port_subset_healthy = self.compute_health_bitset_for_mask_with_locality(
            health,
            &candidate_mask,
            port_locality,
            port_subset_failover,
        );

        if port_subset_healthy.is_empty() {
            return None;
        }

        let (port_subset_healthy, _) = self.preferred_locality_bitset(
            &port_subset_healthy,
            &locality_scope,
            port_locality,
            port_subset_failover,
        );
        self.select_with_bitset_using(
            ctx_key,
            &port_subset_healthy,
            self.port_subset_algorithm(port_state, subset_name),
            self.port_subset_rr_counter(port_state),
            self.port_subset_wrr_state(port_state, subset_name),
            self.port_subset_hash_ring(port_state, subset_name),
            port_locality,
        )
    }

    /// Vec-based fallback for select_excluding() when targets.len() > MAX_BITSET_TARGETS.
    fn select_excluding_vec_fallback(
        &self,
        ctx_key: &str,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        // Strict locality uses the unexcluded lane for local-presence decisions;
        // retry exclusion only applies to selectable candidates.
        let (candidate_indices, locality_scope): (Vec<usize>, Vec<usize>) =
            if filter.eligible.is_some() {
                build_eligible_retry_candidate_and_locality_scope_indices(
                    &self.targets,
                    filter,
                    contract,
                    0..self.targets.len(),
                )
            } else {
                let scope_indices: Vec<usize> = (0..self.targets.len()).collect();
                let candidate_indices: Vec<usize> = scope_indices
                    .iter()
                    .copied()
                    .filter(|&idx| !filter.rejects(&self.targets[idx], contract))
                    .collect();
                (candidate_indices, scope_indices)
            };
        if candidate_indices.is_empty() {
            return None;
        }
        let healthy = self.healthy_targets_vec_for_indices(health, &candidate_indices);
        if healthy.is_empty() {
            return None;
        }

        let (healthy, _) = self.preferred_locality_candidates(
            healthy,
            &locality_scope,
            self.locality_lb.as_ref(),
            self.failover_enabled,
        );
        self.select_from_candidates_vec(ctx_key, &healthy)
    }

    fn select_excluding_port_vec_fallback(
        &self,
        ctx_key: &str,
        port_state: &PortLbState,
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        // Strict locality uses the unexcluded port lane for local-presence
        // decisions; retry exclusion only applies to selectable candidates.
        let (candidate_indices, locality_scope): (Vec<usize>, Vec<usize>) =
            if filter.eligible.is_some() {
                build_eligible_retry_candidate_and_locality_scope_indices(
                    &self.targets,
                    filter,
                    contract,
                    port_state.target_indices.iter().copied(),
                )
            } else {
                let scope_indices: Vec<usize> = port_state.target_indices.clone();
                let candidate_indices: Vec<usize> = port_state
                    .target_indices
                    .iter()
                    .copied()
                    .filter(|&idx| !filter.rejects(&self.targets[idx], contract))
                    .collect();
                (candidate_indices, scope_indices)
            };
        if candidate_indices.is_empty() {
            return None;
        }
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let candidates = self.healthy_targets_vec_for_indices_with_locality(
            health,
            &candidate_indices,
            port_locality,
            port_state.failover_enabled,
        );
        if candidates.is_empty() {
            return None;
        }
        let (candidates, _) = self.preferred_locality_candidates(
            candidates,
            &locality_scope,
            port_locality,
            port_state.failover_enabled,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &candidates,
            port_state.algorithm,
            &port_state.rr_counter,
            &port_state.wrr_state,
            &port_state.hash_ring,
            port_locality,
        )
    }

    #[allow(clippy::too_many_arguments)] // Mirrors the bounded bitset lane's explicit inputs.
    fn select_excluding_port_subset_vec_fallback(
        &self,
        ctx_key: &str,
        port_state: &PortLbState,
        subset_name: &str,
        subset_indices: &[usize],
        filter: RetryCandidateFilter<'_>,
        contract: RetryExcludeContract,
        health: Option<&HealthContext<'_>>,
    ) -> Option<Arc<UpstreamTarget>> {
        // Build subset∩port, then drop excluded (previously tried) target(s)
        // from the candidate list BEFORE sizing the ejection cap (mirrors the
        // bitset path), so the cap's denominator/budget evaluate over the actual
        // retry candidates rather than spending the readmission on an excluded
        // target. A `Vec` here is acceptable — this is the >128-target fallback.
        let (candidate_indices, locality_scope): (Vec<usize>, Vec<usize>) =
            if filter.eligible.is_some() {
                let port_mask =
                    membership_mask_for_indices(self.targets.len(), &port_state.target_indices);
                build_eligible_retry_candidate_and_locality_scope_indices(
                    &self.targets,
                    filter,
                    contract,
                    subset_indices
                        .iter()
                        .copied()
                        .filter(|&idx| port_mask.get(idx).copied().unwrap_or(false)),
                )
            } else {
                let strict_scope =
                    self.subset_port_intersection_vec(subset_indices, &port_state.target_indices);
                let intersection: Vec<usize> = strict_scope
                    .iter()
                    .copied()
                    .filter(|&idx| !filter.rejects(&self.targets[idx], contract))
                    .collect();
                (intersection, strict_scope)
            };
        if candidate_indices.is_empty() {
            return None;
        }
        let port_locality = port_state
            .locality_lb
            .as_ref()
            .or(self.locality_lb.as_ref());
        let port_subset_failover = self.failover_enabled_for_port_subset(port_state, subset_name);
        let candidates = self.healthy_targets_vec_for_indices_with_locality(
            health,
            &candidate_indices,
            port_locality,
            port_subset_failover,
        );
        if candidates.is_empty() {
            return None;
        }
        let (candidates, _) = self.preferred_locality_candidates(
            candidates,
            &locality_scope,
            port_locality,
            port_subset_failover,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &candidates,
            self.port_subset_algorithm(port_state, subset_name),
            self.port_subset_rr_counter(port_state),
            self.port_subset_wrr_state(port_state, subset_name),
            self.port_subset_hash_ring(port_state, subset_name),
            port_locality,
        )
    }

    fn select_excluding_subset_vec_fallback(
        &self,
        ctx_key: &str,
        subset_name: &str,
        subset_indices: &[usize],
        filter: RetryCandidateFilter<'_>,
        health: Option<&HealthContext<'_>>,
        contract: RetryExcludeContract,
    ) -> Option<Arc<UpstreamTarget>> {
        // Drop excluded (previously tried) target(s) from the subset candidate
        // list BEFORE sizing the ejection cap (mirrors the bitset path), so the
        // cap's denominator/budget evaluate over the actual retry candidates
        // rather than spending the readmission on an excluded target. A `Vec`
        // here is acceptable — this is the >128-target fallback.
        let (candidate_indices, locality_scope): (Vec<usize>, Vec<usize>) =
            if filter.eligible.is_some() {
                build_eligible_retry_candidate_and_locality_scope_indices(
                    &self.targets,
                    filter,
                    contract,
                    subset_indices.iter().copied(),
                )
            } else {
                let strict_scope = subset_indices.to_vec();
                let candidate_indices: Vec<usize> = subset_indices
                    .iter()
                    .copied()
                    .filter(|&idx| !filter.rejects(&self.targets[idx], contract))
                    .collect();
                (candidate_indices, strict_scope)
            };
        if candidate_indices.is_empty() {
            return None;
        }
        let subset_failover = self.failover_enabled_for_subset(subset_name);
        let subset_healthy = self.healthy_targets_vec_for_indices_with_locality(
            health,
            &candidate_indices,
            self.locality_lb.as_ref(),
            subset_failover,
        );

        if subset_healthy.is_empty() {
            return None;
        }
        let (subset_healthy, _) = self.preferred_locality_candidates(
            subset_healthy,
            &locality_scope,
            self.locality_lb.as_ref(),
            subset_failover,
        );

        self.select_from_candidates_vec_using(
            ctx_key,
            &subset_healthy,
            self.subset_algorithm(subset_name),
            &self.rr_counter,
            self.subset_wrr_state(subset_name),
            self.subset_hash_ring(subset_name),
            self.locality_lb.as_ref(),
        )
    }

    // ─── Bitset-based algorithm implementations (zero-alloc hot path) ────────

    /// Smooth weighted round-robin (NGINX algorithm) using bitset.
    ///
    /// Steady-state path is wait-free: hit a precomputed order for the current
    /// healthy fingerprint in the bounded slot cache and advance a sharded
    /// atomic counter. Schedule rebuild runs only on rate-sampled / cold-fill
    /// fingerprint misses — see [`WrrLaneState`].
    fn select_wrr_bitset(
        &self,
        healthy: &HealthBitset,
        wrr_state: &WrrLaneState,
    ) -> Option<Arc<UpstreamTarget>> {
        if !wrr_state.is_active() || healthy.is_empty() {
            return None;
        }

        let fingerprint = healthy.bits;
        if let Some(schedule) = wrr_state.hit_bitset_schedule(fingerprint)
            && let Some(target) = self.pick_wrr_bitset_schedule(healthy, &schedule)
        {
            return Some(target);
        }

        self.rebuild_wrr_schedule_bitset(healthy, wrr_state, fingerprint)
    }

    fn pick_wrr_bitset_schedule(
        &self,
        healthy: &HealthBitset,
        schedule: &WrrSchedule,
    ) -> Option<Arc<UpstreamTarget>> {
        if schedule.zero_weight {
            let ticket = schedule.counters[wrr_counter_shard()].fetch_add(1, Ordering::Relaxed);
            let target_idx = healthy.nth_set_bit(ticket as usize);
            return Some(Arc::clone(&self.targets[target_idx]));
        }
        if schedule.is_lottery_only() {
            let ticket = schedule.counters[wrr_counter_shard()].fetch_add(1, Ordering::Relaxed);
            return self.pick_wrr_lottery_bitset(healthy, ticket);
        }
        Self::pick_from_wrr_schedule(schedule, |idx| {
            healthy
                .contains(idx)
                .then(|| Arc::clone(&self.targets[idx]))
        })
    }

    /// Allocation-free weighted lottery / all-zero RR over a bitset healthy set.
    ///
    /// Shared by the miss path and by lottery-only schedule hits (work-budget
    /// sentinel). `ticket` is the selection entropy (miss counter or shard).
    fn pick_wrr_lottery_bitset(
        &self,
        healthy: &HealthBitset,
        ticket: u64,
    ) -> Option<Arc<UpstreamTarget>> {
        let healthy_count = healthy.count();
        if healthy_count == 0 {
            return None;
        }

        let mut total_weight = 0u64;
        healthy.for_each_set_bit(|idx| {
            total_weight = total_weight.saturating_add(u64::from(self.targets[idx].weight));
        });

        if total_weight == 0 {
            let target_idx = healthy.nth_set_bit((ticket % healthy_count as u64) as usize);
            return Some(Arc::clone(&self.targets[target_idx]));
        }

        let mut cursor = golden_ratio_hash(ticket) % total_weight;
        let mut chosen = None;
        healthy.for_each_set_bit(|idx| {
            if chosen.is_some() {
                return;
            }
            let weight = u64::from(self.targets[idx].weight);
            if weight == 0 {
                return;
            }
            if cursor < weight {
                chosen = Some(idx);
            } else {
                cursor = cursor.saturating_sub(weight);
            }
        });
        chosen.map(|idx| Arc::clone(&self.targets[idx]))
    }

    /// Allocation-free miss path: O(healthy) scan, no smooth-schedule build.
    ///
    /// Positive-weight targets use a weighted lottery over current weights;
    /// all-zero sets keep the historical round-robin fallback. This is the
    /// contention / churn tradeoff vs exact smooth-WRR interleaving.
    fn pick_wrr_miss_fallback_bitset(
        &self,
        healthy: &HealthBitset,
        wrr_state: &WrrLaneState,
    ) -> Option<Arc<UpstreamTarget>> {
        let ticket = wrr_state.next_miss_fallback();
        self.pick_wrr_lottery_bitset(healthy, ticket)
    }

    fn build_wrr_schedule_bitset(
        &self,
        healthy: &HealthBitset,
        wrr_state: &WrrLaneState,
        fingerprint: u128,
    ) -> Arc<WrrSchedule> {
        let mut weighted = Vec::with_capacity(healthy.count());
        healthy.for_each_set_bit(|idx| {
            weighted.push((idx, self.targets[idx].weight));
        });
        let seed = wrr_state.next_schedule_seed();
        let key = WrrScheduleKey::Bitset(fingerprint);
        match build_smooth_wrr_order(&weighted) {
            WrrOrderBuild::Smooth(order) => {
                Arc::new(WrrSchedule::with_seed(key, order, false, seed, 0))
            }
            WrrOrderBuild::ZeroWeight => Arc::new(WrrSchedule::with_seed(
                key,
                Box::new([]),
                true,
                seed,
                healthy.count(),
            )),
            WrrOrderBuild::LotteryOnly => {
                // Exact-key sentinel: subsequent hits skip the quadratic build.
                Arc::new(WrrSchedule::with_seed(key, Box::new([]), false, seed, 0))
            }
        }
    }

    fn rebuild_wrr_schedule_bitset(
        &self,
        healthy: &HealthBitset,
        wrr_state: &WrrLaneState,
        fingerprint: u128,
    ) -> Option<Arc<UpstreamTarget>> {
        // Contention-bounded: try_lock only. Contending / unsampled misses never
        // build an ephemeral schedule — they use the allocation-free scan.
        if let Ok(_guard) = wrr_state.rebuild.try_lock() {
            if let Some(schedule) = wrr_state.lookup_bitset_schedule(fingerprint) {
                return self.pick_wrr_bitset_schedule(healthy, &schedule);
            }
            if wrr_state.should_publish_on_miss() {
                let new_schedule = self.build_wrr_schedule_bitset(healthy, wrr_state, fingerprint);
                wrr_state.publish_schedule(Arc::clone(&new_schedule));
                return self.pick_wrr_bitset_schedule(healthy, &new_schedule);
            }
        } else if let Some(schedule) = wrr_state.lookup_bitset_schedule(fingerprint) {
            return self.pick_wrr_bitset_schedule(healthy, &schedule);
        }

        self.pick_wrr_miss_fallback_bitset(healthy, wrr_state)
    }

    #[inline]
    fn pick_from_wrr_schedule(
        schedule: &WrrSchedule,
        resolve: impl Fn(usize) -> Option<Arc<UpstreamTarget>>,
    ) -> Option<Arc<UpstreamTarget>> {
        if schedule.order.is_empty() {
            return None;
        }
        let ticket = schedule.counters[wrr_counter_shard()].fetch_add(1, Ordering::Relaxed);
        let idx = schedule.order[(ticket % schedule.order.len() as u64) as usize];
        resolve(idx)
    }

    /// Smooth weighted round-robin (NGINX algorithm) — Vec fallback for >128
    /// targets. Same wait-free multi-fingerprint schedule + sharded per-schedule
    /// atomic counter model as the bitset path; cache identity compares the
    /// healthy original indices exactly.
    fn select_wrr_vec(
        &self,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        wrr_state: &WrrLaneState,
    ) -> Option<Arc<UpstreamTarget>> {
        if candidates.is_empty() || !wrr_state.is_active() {
            return None;
        }

        if let Some(schedule) = wrr_state.hit_vec_schedule(candidates)
            && let Some(target) = Self::pick_wrr_vec_schedule(candidates, &schedule)
        {
            return Some(target);
        }

        self.rebuild_wrr_schedule_vec(candidates, wrr_state)
    }

    fn pick_wrr_vec_schedule(
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        schedule: &WrrSchedule,
    ) -> Option<Arc<UpstreamTarget>> {
        if schedule.zero_weight {
            let ticket = schedule.counters[wrr_counter_shard()].fetch_add(1, Ordering::Relaxed);
            return Some(Arc::clone(candidates[ticket as usize % candidates.len()].1));
        }
        if schedule.is_lottery_only() {
            let ticket = schedule.counters[wrr_counter_shard()].fetch_add(1, Ordering::Relaxed);
            return Self::pick_wrr_lottery_vec(candidates, ticket);
        }
        Self::pick_from_wrr_schedule(schedule, |orig_idx| {
            resolve_wrr_vec_candidate(candidates, orig_idx).map(Arc::clone)
        })
    }

    /// Allocation-free weighted lottery / all-zero RR over a Vec candidate slice.
    fn pick_wrr_lottery_vec(
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        ticket: u64,
    ) -> Option<Arc<UpstreamTarget>> {
        if candidates.is_empty() {
            return None;
        }

        let mut total_weight = 0u64;
        for (_, target) in candidates {
            total_weight = total_weight.saturating_add(u64::from(target.weight));
        }

        if total_weight == 0 {
            return Some(Arc::clone(
                candidates[(ticket as usize) % candidates.len()].1,
            ));
        }

        let mut cursor = golden_ratio_hash(ticket) % total_weight;
        for (_, target) in candidates {
            let weight = u64::from(target.weight);
            if weight == 0 {
                continue;
            }
            if cursor < weight {
                return Some(Arc::clone(target));
            }
            cursor = cursor.saturating_sub(weight);
        }
        None
    }

    /// Allocation-free Vec miss path — same lottery / all-zero RR contract as
    /// the bitset fallback, scanning only the current candidate slice.
    fn pick_wrr_miss_fallback_vec(
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        wrr_state: &WrrLaneState,
    ) -> Option<Arc<UpstreamTarget>> {
        let ticket = wrr_state.next_miss_fallback();
        Self::pick_wrr_lottery_vec(candidates, ticket)
    }

    fn build_wrr_schedule_vec(
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        wrr_state: &WrrLaneState,
    ) -> Arc<WrrSchedule> {
        let weighted: Vec<(usize, u32)> = candidates
            .iter()
            .map(|&(idx, target)| (idx, target.weight))
            .collect();
        let seed = wrr_state.next_schedule_seed();
        let key = WrrScheduleKey::Indices(
            candidates
                .iter()
                .map(|(idx, _)| *idx)
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        match build_smooth_wrr_order(&weighted) {
            WrrOrderBuild::Smooth(order) => {
                Arc::new(WrrSchedule::with_seed(key, order, false, seed, 0))
            }
            WrrOrderBuild::ZeroWeight => Arc::new(WrrSchedule::with_seed(
                key,
                Box::new([]),
                true,
                seed,
                candidates.len(),
            )),
            WrrOrderBuild::LotteryOnly => {
                Arc::new(WrrSchedule::with_seed(key, Box::new([]), false, seed, 0))
            }
        }
    }

    fn rebuild_wrr_schedule_vec(
        &self,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        wrr_state: &WrrLaneState,
    ) -> Option<Arc<UpstreamTarget>> {
        if let Ok(_guard) = wrr_state.rebuild.try_lock() {
            if let Some(schedule) = wrr_state.lookup_vec_schedule(candidates) {
                return Self::pick_wrr_vec_schedule(candidates, &schedule);
            }
            if wrr_state.should_publish_on_miss() {
                let new_schedule = Self::build_wrr_schedule_vec(candidates, wrr_state);
                wrr_state.publish_schedule(Arc::clone(&new_schedule));
                return Self::pick_wrr_vec_schedule(candidates, &new_schedule);
            }
        } else if let Some(schedule) = wrr_state.lookup_vec_schedule(candidates) {
            return Self::pick_wrr_vec_schedule(candidates, &schedule);
        }

        Self::pick_wrr_miss_fallback_vec(candidates, wrr_state)
    }

    /// Select target with least active connections using bitset.
    fn select_least_connections_bitset(
        &self,
        healthy: &HealthBitset,
    ) -> Option<Arc<UpstreamTarget>> {
        let mut min_conns = i64::MAX;
        let mut best_idx = 0;
        let mut found = false;

        for (i, state) in self
            .target_state
            .iter()
            .enumerate()
            .take(self.targets.len())
        {
            if !healthy.contains(i) {
                continue;
            }
            let conns = state.active_connections();
            if !found || conns < min_conns {
                min_conns = conns;
                best_idx = i;
                found = true;
            }
        }

        if found {
            Some(Arc::clone(&self.targets[best_idx]))
        } else {
            None
        }
    }

    /// Select the target with the lowest latency EWMA using bitset.
    ///
    /// See the module-level documentation on `select_least_latency_vec` for
    /// the warm-up / late-joiner / steady-state semantics — this is the
    /// zero-allocation equivalent using a `HealthBitset`.
    fn select_least_latency_bitset(
        &self,
        healthy: &HealthBitset,
        rr_counter: &SelectionCounterShards,
    ) -> Option<Arc<UpstreamTarget>> {
        let hcount = healthy.count();
        if hcount == 0 {
            return None;
        }

        let mut warmed_count = 0usize;
        let mut any_has_data = false;
        let mut unwarmed_count = 0usize;

        for (i, state) in self
            .target_state
            .iter()
            .enumerate()
            .take(self.targets.len())
        {
            if !healthy.contains(i) {
                continue;
            }
            let samples = state.latency_sample_count();
            if samples >= LATENCY_WARMUP_THRESHOLD {
                warmed_count += 1;
            } else {
                unwarmed_count += 1;
            }
            if samples > 0 {
                any_has_data = true;
            }
        }

        // Initial warm-up: round-robin so all targets get baseline measurements.
        if warmed_count == 0 || !any_has_data {
            let idx = selection_counter_ticket(rr_counter) as usize;
            let target_idx = healthy.nth_set_bit(idx);
            return Some(Arc::clone(&self.targets[target_idx]));
        }

        let all_warmed_up = unwarmed_count == 0;

        // Mixed warm-up: bound exploration of sub-threshold targets so a
        // never-sampled / persistently failing peer cannot pin all traffic.
        // Explore with a fixed permille of selections via RR among unwarmed;
        // otherwise pick the best warmed EWMA.
        if !all_warmed_up {
            let ticket = selection_counter_ticket(rr_counter);
            if let Some(mut skip) = unwarmed_explore_slot(ticket, unwarmed_count) {
                // Round-robin among unwarmed healthy targets only.
                for i in 0..self.targets.len() {
                    if !healthy.contains(i) {
                        continue;
                    }
                    let samples = self.target_state[i].latency_sample_count();
                    if samples >= LATENCY_WARMUP_THRESHOLD {
                        continue;
                    }
                    if skip == 0 {
                        return Some(Arc::clone(&self.targets[i]));
                    }
                    skip -= 1;
                }
                // Fall through to warmed selection if unwarmed set raced empty.
            }

            let mut best_latency = u64::MAX;
            let mut best_idx = 0;
            let mut found = false;
            for (i, state) in self
                .target_state
                .iter()
                .enumerate()
                .take(self.targets.len())
            {
                if !healthy.contains(i) {
                    continue;
                }
                if state.latency_sample_count() < LATENCY_WARMUP_THRESHOLD {
                    continue;
                }
                let latency = state.latency_ewma_raw();
                if !found || latency < best_latency {
                    best_latency = latency;
                    best_idx = i;
                    found = true;
                }
            }
            if found && best_latency != LATENCY_UNSET {
                return Some(Arc::clone(&self.targets[best_idx]));
            }
            // No usable warmed EWMA — fall back to RR across healthy set.
            let idx = ticket as usize;
            let target_idx = healthy.nth_set_bit(idx);
            return Some(Arc::clone(&self.targets[target_idx]));
        }

        // Steady-state: all healthy candidates are warmed — pick lowest EWMA.
        let mut best_latency = u64::MAX;
        let mut best_idx = 0;
        let mut found = false;

        for (i, state) in self
            .target_state
            .iter()
            .enumerate()
            .take(self.targets.len())
        {
            if !healthy.contains(i) {
                continue;
            }
            let latency = state.latency_ewma_raw();
            if !found || latency < best_latency {
                best_latency = latency;
                best_idx = i;
                found = true;
            }
        }

        if best_latency == LATENCY_UNSET {
            let idx = selection_counter_ticket(rr_counter) as usize;
            let target_idx = healthy.nth_set_bit(idx);
            return Some(Arc::clone(&self.targets[target_idx]));
        }

        Some(Arc::clone(&self.targets[best_idx]))
    }

    /// Consistent hash: find the target on the ring closest to the hash of
    /// `ctx_key`. Uses the bitset for O(1) candidate membership check per
    /// ring position instead of O(candidates) linear scan.
    #[cfg(test)]
    fn select_consistent_hash_bitset(
        &self,
        ctx_key: &str,
        healthy: &HealthBitset,
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_consistent_hash_bitset_with_ring(ctx_key, healthy, &self.hash_ring)
    }

    fn select_consistent_hash_bitset_with_ring(
        &self,
        ctx_key: &str,
        healthy: &HealthBitset,
        hash_ring: &HashRing,
    ) -> Option<Arc<UpstreamTarget>> {
        if healthy.is_empty() || hash_ring.is_empty() {
            return None;
        }

        let hash = fx_hash_str(ctx_key);

        // Walk the ring from the key's point — O(1) bitset check per visited
        // position, skipping runs of one ineligible target.
        if let Some(target_idx) = hash_ring.first_eligible(hash, |idx| healthy.contains(idx)) {
            return Some(Arc::clone(&self.targets[target_idx]));
        }

        // The walk found no eligible point within its step bound, or no
        // eligible candidate owns a point (weight-0 targets have none, issue
        // #8058). Fall back to weighted rendezvous (HRW) hashing over the
        // eligible candidates: proportional to weight, deterministic, and
        // minimal-remapping when eligible targets are added or removed, while
        // still giving no new keys to weight 0 while a positive weight is
        // eligible.
        self.consistent_hash_fallback_bitset(healthy, hash)
            .and_then(|target_idx| self.targets.get(target_idx))
            .map(Arc::clone)
    }

    /// Precomputed stable HRW identity seed for `target_idx`. Always populated
    /// whenever any consistent-hash ring on this balancer is non-empty.
    #[inline]
    fn consistent_hash_target_seed(&self, target_idx: usize) -> u64 {
        self.consistent_hash_target_seeds
            .get(target_idx)
            .copied()
            .unwrap_or_else(|| splitmix64_mix(target_idx as u64))
    }

    /// Weighted rendezvous (HRW) fallback over a non-empty eligible bitset:
    /// picks the positive-weight eligible target with the highest
    /// `weight / -ln(u)` score, or unweighted HRW when every eligible weight
    /// is zero (matching weighted round-robin's all-zero fallback).
    /// O(eligible), no allocation.
    fn consistent_hash_fallback_bitset(&self, healthy: &HealthBitset, hash: u64) -> Option<usize> {
        let mut picker = WeightedHrwPicker::new(hash);
        healthy.for_each_set_bit(|idx| {
            if let Some(target) = self.targets.get(idx) {
                picker.consider(idx, self.consistent_hash_target_seed(idx), target.weight);
            }
        });
        picker.finish()
    }

    // ─── Vec-based algorithm implementations (fallback for >128 targets) ─────

    /// Select target with least active connections — Vec fallback.
    fn select_least_connections_vec(
        &self,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
    ) -> Option<Arc<UpstreamTarget>> {
        if candidates.is_empty() {
            return None;
        }

        let mut min_conns = i64::MAX;
        let mut best = &candidates[0];

        for candidate in candidates {
            let conns = self.target_state[candidate.0].active_connections();
            if conns < min_conns {
                min_conns = conns;
                best = candidate;
            }
        }

        Some(Arc::clone(best.1))
    }

    /// Select the target with the lowest latency EWMA — Vec fallback.
    ///
    /// **Warm-up phase**: At initial startup, round-robin is used until every
    /// healthy candidate has at least `LATENCY_WARMUP_THRESHOLD` samples.
    ///
    /// **Late joiners / recovery**: Sub-threshold targets receive a bounded
    /// fraction of selections (see `LATENCY_WARMUP_EXPLORE_PERMILLE`) via
    /// round-robin among unwarmed peers — never an unconditional preference
    /// over warmed targets. Failed attempts count toward the warm-up threshold
    /// with a penalty EWMA sample.
    ///
    /// **Steady-state**: Selects the candidate with the lowest EWMA value.
    ///
    /// **No data**: Falls back to round-robin.
    fn select_least_latency_vec(
        &self,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        rr_counter: &SelectionCounterShards,
    ) -> Option<Arc<UpstreamTarget>> {
        if candidates.is_empty() {
            return None;
        }

        let mut warmed_count = 0usize;
        let mut any_has_data = false;
        let mut unwarmed_count = 0usize;
        for (idx, _) in candidates {
            let samples = self.target_state[*idx].latency_sample_count();
            if samples >= LATENCY_WARMUP_THRESHOLD {
                warmed_count += 1;
            } else {
                unwarmed_count += 1;
            }
            if samples > 0 {
                any_has_data = true;
            }
        }

        if warmed_count == 0 || !any_has_data {
            let idx = selection_counter_ticket(rr_counter) as usize;
            return Some(Arc::clone(candidates[idx % candidates.len()].1));
        }

        let all_warmed_up = unwarmed_count == 0;

        if !all_warmed_up {
            let ticket = selection_counter_ticket(rr_counter);
            if let Some(mut skip) = unwarmed_explore_slot(ticket, unwarmed_count) {
                for candidate in candidates {
                    let samples = self.target_state[candidate.0].latency_sample_count();
                    if samples >= LATENCY_WARMUP_THRESHOLD {
                        continue;
                    }
                    if skip == 0 {
                        return Some(Arc::clone(candidate.1));
                    }
                    skip -= 1;
                }
            }

            let mut best_latency = u64::MAX;
            let mut best = candidates[0];
            let mut found = false;
            for candidate in candidates {
                let state = &self.target_state[candidate.0];
                if state.latency_sample_count() < LATENCY_WARMUP_THRESHOLD {
                    continue;
                }
                let latency = state.latency_ewma_raw();
                if !found || latency < best_latency {
                    best_latency = latency;
                    best = *candidate;
                    found = true;
                }
            }
            if found && best_latency != LATENCY_UNSET {
                return Some(Arc::clone(best.1));
            }
            let idx = ticket as usize;
            return Some(Arc::clone(candidates[idx % candidates.len()].1));
        }

        let mut best_latency = u64::MAX;
        let mut best = candidates[0];

        for candidate in candidates {
            let latency = self.target_state[candidate.0].latency_ewma_raw();
            if latency < best_latency {
                best_latency = latency;
                best = *candidate;
            }
        }

        if best_latency == LATENCY_UNSET {
            let idx = selection_counter_ticket(rr_counter) as usize;
            return Some(Arc::clone(candidates[idx % candidates.len()].1));
        }

        Some(Arc::clone(best.1))
    }

    /// Consistent hash — Vec fallback (more than 128 targets). Candidate
    /// membership during the ring walk is a binary search on the
    /// ascending-original-index candidate slice (see
    /// [`resolve_wrr_vec_candidate`]), so selection allocates nothing.
    #[cfg(test)]
    fn select_consistent_hash_vec(
        &self,
        ctx_key: &str,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
    ) -> Option<Arc<UpstreamTarget>> {
        self.select_consistent_hash_vec_with_ring(ctx_key, candidates, &self.hash_ring)
    }

    fn select_consistent_hash_vec_with_ring(
        &self,
        ctx_key: &str,
        candidates: &[(usize, &Arc<UpstreamTarget>)],
        hash_ring: &HashRing,
    ) -> Option<Arc<UpstreamTarget>> {
        if candidates.is_empty() || hash_ring.is_empty() {
            return None;
        }

        let hash = fx_hash_str(ctx_key);

        // Vec candidates keep ascending original-index order, so membership is
        // an allocation-free binary search instead of a per-selection HashSet
        // (issue #7207). A hit always names a real candidate.
        if let Some(target_idx) = hash_ring.first_eligible(hash, |idx| {
            resolve_wrr_vec_candidate(candidates, idx).is_some()
        }) && let Some(target) = resolve_wrr_vec_candidate(candidates, target_idx)
        {
            return Some(Arc::clone(target));
        }

        // Walk bound reached or no eligible candidate owns a point; same
        // weighted rendezvous (HRW) fallback as the bitset variant above.
        self.consistent_hash_fallback_vec(candidates, hash)
            .map(Arc::clone)
    }

    /// Weighted rendezvous (HRW) fallback over a non-empty Vec candidate slice
    /// (`> MAX_BITSET_TARGETS`). Uses the same scoring and tie-breaking as
    /// [`Self::consistent_hash_fallback_bitset`]. O(eligible), no allocation.
    fn consistent_hash_fallback_vec<'a>(
        &self,
        candidates: &[(usize, &'a Arc<UpstreamTarget>)],
        hash: u64,
    ) -> Option<&'a Arc<UpstreamTarget>> {
        let mut picker = WeightedHrwPicker::new(hash);
        for (pos, &(idx, target)) in candidates.iter().enumerate() {
            picker.consider(pos, self.consistent_hash_target_seed(idx), target.weight);
        }
        picker
            .finish()
            .and_then(|pos| candidates.get(pos))
            .map(|(_, target)| *target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_smooth_wrr_order_matches_nginx_sequence() {
        // Classic NGINX smooth WRR for weights 5:1:2 over indices 0,1,2.
        match build_smooth_wrr_order(&[(0, 5), (1, 1), (2, 2)]) {
            WrrOrderBuild::Smooth(order) => {
                assert_eq!(&order[..], &[0, 2, 0, 0, 1, 0, 2, 0]);
            }
            other => panic!("ordinary weights must build exact smooth order, got {other:?}"),
        }
    }

    #[test]
    fn bounded_wrr_period_does_not_starve_extreme_low_weight_target() {
        // Two candidates × 8192 steps = 16384 work units ≪ budget → exact SWRR.
        match build_smooth_wrr_order(&[(7, 65_535), (9, 1)]) {
            WrrOrderBuild::Smooth(order) => {
                assert_eq!(order.len(), WRR_MAX_SCHEDULE_LEN);
                assert_eq!(order.iter().filter(|&&idx| idx == 7).count(), 8_191);
                assert_eq!(order.iter().filter(|&&idx| idx == 9).count(), 1);
            }
            other => panic!("two-target capped period must stay exact, got {other:?}"),
        }
    }

    #[test]
    fn oversized_smooth_wrr_build_returns_lottery_only_sentinel() {
        // 1000 positive candidates × 8192 capped steps exceeds
        // WRR_SMOOTH_BUILD_MAX_WORK (8192 × 128); construction must refuse the
        // quadratic loop so callers can publish a lottery-only key sentinel.
        let weighted: Vec<(usize, u32)> = (0..1_000)
            .map(|idx| (idx, if idx == 0 { 65_535 } else { 1 }))
            .collect();
        assert!(
            matches!(
                build_smooth_wrr_order(&weighted),
                WrrOrderBuild::LotteryOnly
            ),
            "pathological candidate×period work must be lottery-only"
        );
        // Work estimate uses checked mul; prove the threshold itself.
        let work = (WRR_MAX_SCHEDULE_LEN as u64).saturating_mul(1_000);
        assert!(work > WRR_SMOOTH_BUILD_MAX_WORK);
    }

    #[test]
    fn zero_weight_build_is_explicit() {
        assert!(matches!(
            build_smooth_wrr_order(&[(0, 0), (1, 0)]),
            WrrOrderBuild::ZeroWeight
        ));
    }

    #[test]
    fn zero_weight_shard_phases_are_offset_across_healthy_count() {
        let healthy_count = 32usize;
        let seed = 7u64;
        let schedule = WrrSchedule::with_seed(
            WrrScheduleKey::Bitset(0xabc),
            Box::new([]),
            true,
            seed,
            healthy_count,
        );
        let stride = (healthy_count / WRR_COUNTER_SHARDS).max(1) as u64;
        for (i, counter) in schedule.counters.iter().enumerate() {
            assert_eq!(
                counter.load(Ordering::Relaxed),
                seed.wrapping_add((i as u64).wrapping_mul(stride)),
                "shard {i} phase"
            );
        }
        // Distinct shards must not all share the same starting phase.
        let first = schedule.counters[0].load(Ordering::Relaxed);
        assert!(
            schedule
                .counters
                .iter()
                .any(|c| c.load(Ordering::Relaxed) != first),
            "zero-weight shards must be phase-distributed"
        );
    }

    #[test]
    fn selection_counter_shards_use_golden_phase_stride() {
        let counters = new_selection_counters();
        for (i, counter) in counters.iter().enumerate() {
            assert_eq!(
                counter.load(Ordering::Relaxed),
                (i as u64).wrapping_mul(SELECTION_COUNTER_PHASE_STRIDE),
                "shard {i} phase"
            );
        }
        let first = counters[0].load(Ordering::Relaxed);
        assert!(
            counters.iter().any(|c| c.load(Ordering::Relaxed) != first),
            "selection counter shards must be phase-distributed"
        );
    }

    #[test]
    fn selection_counter_phase_stride_avoids_small_modulo_lockstep() {
        // Independently check RR target counts and weighted-bucket totals used
        // on the hot path: an all-zero init collapses every shard onto residue 0.
        let counters = new_selection_counters();
        for modulus in [2u64, 3, 5, 7, 100] {
            let residues: Vec<u64> = (0..WRR_COUNTER_SHARDS)
                .map(|i| counters[i].load(Ordering::Relaxed) % modulus)
                .collect();
            assert!(
                residues.iter().any(|&r| r != residues[0]),
                "phase stride must not lockstep mod {modulus}; got {residues:?}"
            );
        }
        // Random / distribute consume golden_ratio_hash(ticket) before modulo.
        for modulus in [2u64, 3, 5, 7, 100] {
            let residues: Vec<u64> = (0..WRR_COUNTER_SHARDS)
                .map(|i| {
                    let ticket = counters[i].load(Ordering::Relaxed);
                    golden_ratio_hash(ticket) % modulus
                })
                .collect();
            assert!(
                residues.iter().any(|&r| r != residues[0]),
                "hashed phase stride must not lockstep mod {modulus}; got {residues:?}"
            );
        }
    }

    #[test]
    fn resolve_wrr_vec_candidate_first_middle_last_and_absent() {
        let t0 = Arc::new(make_target("h0", 8080));
        let t1 = Arc::new(make_target("h1", 8080));
        let t2 = Arc::new(make_target("h2", 8080));
        // Ascending original indices with a gap (as after an exclusion).
        let candidates: Vec<(usize, &Arc<UpstreamTarget>)> = vec![(0, &t0), (5, &t1), (12, &t2)];

        assert!(Arc::ptr_eq(
            resolve_wrr_vec_candidate(&candidates, 0).expect("first"),
            &t0
        ));
        assert!(Arc::ptr_eq(
            resolve_wrr_vec_candidate(&candidates, 5).expect("middle"),
            &t1
        ));
        assert!(Arc::ptr_eq(
            resolve_wrr_vec_candidate(&candidates, 12).expect("last"),
            &t2
        ));
        assert!(resolve_wrr_vec_candidate(&candidates, 3).is_none());
        assert!(resolve_wrr_vec_candidate(&candidates, 99).is_none());
    }

    // ── HealthBitset tests ──────────────────────────────────────────────

    #[test]
    fn bitset_all_zero_is_empty() {
        let bs = HealthBitset::all(0);
        assert!(bs.is_empty());
        assert_eq!(bs.count(), 0);
        assert!(bs.is_all(0));
    }

    #[test]
    fn bitset_all_sets_correct_bits() {
        let bs = HealthBitset::all(5);
        assert_eq!(bs.count(), 5);
        assert!(bs.is_all(5));
        for i in 0..5 {
            assert!(bs.contains(i), "bit {} should be set", i);
        }
        assert!(!bs.contains(5));
    }

    #[test]
    fn bitset_all_128_is_max() {
        let bs = HealthBitset::all(128);
        assert_eq!(bs.count(), 128);
        assert!(bs.is_all(128));
        assert!(bs.contains(0));
        assert!(bs.contains(127));
    }

    #[test]
    fn bitset_set_and_clear() {
        let mut bs = HealthBitset::empty();
        assert!(bs.is_empty());

        bs.set(0);
        bs.set(5);
        bs.set(127);
        assert_eq!(bs.count(), 3);
        assert!(bs.contains(0));
        assert!(bs.contains(5));
        assert!(bs.contains(127));
        assert!(!bs.contains(1));

        bs.clear(5);
        assert_eq!(bs.count(), 2);
        assert!(!bs.contains(5));

        // Clear already-cleared bit is a no-op
        bs.clear(5);
        assert_eq!(bs.count(), 2);
    }

    #[test]
    fn bitset_nth_set_bit_basic() {
        let mut bs = HealthBitset::empty();
        bs.set(2);
        bs.set(5);
        bs.set(10);

        assert_eq!(bs.nth_set_bit(0), 2);
        assert_eq!(bs.nth_set_bit(1), 5);
        assert_eq!(bs.nth_set_bit(2), 10);
        // Wraps around
        assert_eq!(bs.nth_set_bit(3), 2);
        assert_eq!(bs.nth_set_bit(6), 2);
    }

    #[test]
    fn bitset_nth_set_bit_single() {
        let mut bs = HealthBitset::empty();
        bs.set(42);
        // Any index should return 42 since there's only one set bit
        for i in 0..10 {
            assert_eq!(bs.nth_set_bit(i), 42);
        }
    }

    #[test]
    fn bitset_nth_set_bit_large_index() {
        let bs = HealthBitset::all(3);
        // Large index wraps: 1000 % 3 = 1
        assert_eq!(bs.nth_set_bit(1000), 1);
    }

    #[test]
    fn bitset_boundary_127() {
        // Test the boundary just below 128
        let bs = HealthBitset::all(127);
        assert_eq!(bs.count(), 127);
        assert!(bs.contains(126));
        assert!(!bs.contains(127));
    }

    #[test]
    fn bitset_from_bits_recomputes_len() {
        // len must reflect popcount, not the number of set() calls.
        let bs = HealthBitset::from_bits(0b1011);
        assert_eq!(bs.count(), 3);
        assert!(bs.contains(0));
        assert!(bs.contains(1));
        assert!(!bs.contains(2));
        assert!(bs.contains(3));

        let empty = HealthBitset::from_bits(0);
        assert!(empty.is_empty());
        assert_eq!(empty.count(), 0);
    }

    #[test]
    fn bitset_intersect_keeps_common_bits() {
        let a = bitset_for_indices(&[0, 1, 2, 5]);
        let b = bitset_for_indices(&[1, 5, 9]);
        let both = a.intersect(&b);
        assert_eq!(both.count(), 2);
        assert!(both.contains(1));
        assert!(both.contains(5));
        assert!(!both.contains(0));
        assert!(!both.contains(2));
        assert!(!both.contains(9));

        // Disjoint sets intersect to empty.
        let disjoint = bitset_for_indices(&[0, 1]).intersect(&bitset_for_indices(&[2, 3]));
        assert!(disjoint.is_empty());
    }

    #[test]
    fn bitset_for_each_set_bit_visits_ascending() {
        let bs = bitset_for_indices(&[5, 0, 127, 42]);
        let mut visited = Vec::new();
        bs.for_each_set_bit(|i| visited.push(i));
        assert_eq!(visited, vec![0, 5, 42, 127]);

        // Empty bitset invokes the closure zero times.
        let mut count = 0;
        HealthBitset::empty().for_each_set_bit(|_| count += 1);
        assert_eq!(count, 0);
    }

    // ── Golden ratio hash distribution ──────────────────────────────────

    #[test]
    fn golden_ratio_hash_distributes() {
        // Verify golden_ratio_hash produces diverse values
        let mut seen = std::collections::HashSet::new();
        for i in 0..100u64 {
            let h = golden_ratio_hash(i);
            seen.insert(h);
        }
        // All 100 hashes should be unique
        assert_eq!(seen.len(), 100);
    }

    // ── Consistent hash empty-ring guards ──────────────────────────────

    fn make_target(host: &str, port: u16) -> UpstreamTarget {
        UpstreamTarget {
            host: host.to_string(),
            port,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }
    }

    /// A consistent-hash LoadBalancer with zero targets must have an empty
    /// hash_ring, and `select()` must return `None` without panicking.
    #[test]
    fn consistent_hash_empty_targets_returns_none() {
        let lb = LoadBalancer::new(
            "upstream-empty",
            LoadBalancerAlgorithm::ConsistentHashing,
            &[],
            None,
        );
        assert!(lb.hash_ring.is_empty());
        let result = lb.select("any-key", None);
        assert!(result.is_none());
    }

    /// The bitset-path guard (`select_consistent_hash_bitset`) returns `None`
    /// when the healthy bitset is empty, even if the hash_ring is populated.
    /// This exercises the internal empty-bitset early-return, NOT the public
    /// `select()` all-unhealthy fallback (which rebuilds an all-target bitset).
    #[test]
    fn consistent_hash_empty_bitset_guard_returns_none() {
        let targets = vec![make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)];
        let lb = LoadBalancer::new(
            "upstream-ch",
            LoadBalancerAlgorithm::ConsistentHashing,
            &targets,
            None,
        );
        assert!(!lb.hash_ring.is_empty());

        // With an empty HealthBitset the internal method returns None.
        let empty = HealthBitset::empty();
        let result = lb.select_consistent_hash_bitset("key", &empty);
        assert!(result.is_none());
    }

    /// The Vec-fallback guard (`select_consistent_hash_vec`) returns `None`
    /// when the candidate list is empty.
    #[test]
    fn consistent_hash_empty_candidates_vec_returns_none() {
        let targets = vec![make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)];
        let lb = LoadBalancer::new(
            "upstream-ch",
            LoadBalancerAlgorithm::ConsistentHashing,
            &targets,
            None,
        );
        let empty_candidates: Vec<(usize, &Arc<UpstreamTarget>)> = vec![];
        let result = lb.select_consistent_hash_vec("key", &empty_candidates);
        assert!(result.is_none());
    }

    /// Issue #7207: the Vec fallback's binary-search membership walk selects
    /// exactly the first ring entry that is a candidate, as the previous
    /// HashSet walk did.
    #[test]
    fn consistent_hash_vec_selects_first_candidate_on_ring() {
        let targets: Vec<UpstreamTarget> = (0..200)
            .map(|i| make_target(&format!("10.0.{}.{}", i / 250, i % 250), 8080))
            .collect();
        let lb = LoadBalancer::new(
            "upstream-ch-vec",
            LoadBalancerAlgorithm::ConsistentHashing,
            &targets,
            None,
        );
        // Every third target, ascending original indices.
        let candidates: Vec<(usize, &Arc<UpstreamTarget>)> = lb
            .targets
            .iter()
            .enumerate()
            .filter(|(idx, _)| idx % 3 == 0)
            .collect();
        for key in ["a", "client-1", "client-2", "198.51.100.7", "session-xyz"] {
            let selected = lb
                .select_consistent_hash_vec(key, &candidates)
                .expect("candidates are non-empty");
            let hash = fx_hash_str(key);
            let pos = match lb.hash_ring.binary_search_by_key(&hash, |&(h, _)| h) {
                Ok(p) => p,
                Err(p) => p % lb.hash_ring.len(),
            };
            let expected = (0..lb.hash_ring.len())
                .map(|i| lb.hash_ring[(pos + i) % lb.hash_ring.len()].1)
                .find(|target_idx| target_idx % 3 == 0)
                .expect("ring contains candidate targets");
            assert!(
                Arc::ptr_eq(&selected, &lb.targets[expected]),
                "key {key} must select the first candidate clockwise on the ring"
            );
        }
    }

    /// Non-consistent-hash algorithms have an empty hash_ring by construction.
    /// Calling `select()` must work without touching the ring.
    #[test]
    fn non_consistent_hash_has_empty_ring() {
        for algo in [
            LoadBalancerAlgorithm::RoundRobin,
            LoadBalancerAlgorithm::Random,
            LoadBalancerAlgorithm::WeightedRoundRobin,
            LoadBalancerAlgorithm::LeastConnections,
            LoadBalancerAlgorithm::LeastLatency,
        ] {
            let targets = vec![make_target("10.0.0.1", 8080)];
            let lb = LoadBalancer::new("upstream-rr", algo, &targets, None);
            assert!(
                lb.hash_ring.is_empty(),
                "{:?} should have empty hash_ring",
                algo
            );
            // select() still works for non-consistent-hash algorithms
            let result = lb.select("ignored", None);
            assert!(result.is_some());
        }
    }

    #[test]
    fn non_wrr_port_override_does_not_allocate_wrr_state() {
        let targets = vec![
            make_target("10.0.0.1", 8080),
            make_target("10.0.0.2", 8080),
            make_target("10.0.0.3", 9090),
        ];
        let mut port_overrides = HashMap::new();
        port_overrides.insert(
            8080,
            UpstreamPortOverride {
                algorithm: Some(LoadBalancerAlgorithm::Random),
                ..Default::default()
            },
        );
        port_overrides.insert(
            9090,
            UpstreamPortOverride {
                algorithm: Some(LoadBalancerAlgorithm::WeightedRoundRobin),
                ..Default::default()
            },
        );

        let lb = LoadBalancer::with_subsets_and_port_overrides(
            "upstream-port-wrr-state",
            LoadBalancerAlgorithm::RoundRobin,
            &targets,
            None,
            None,
            Some(&port_overrides),
            None,
            None,
            &HashMap::new(),
            None,
            false,
            None,
        );

        let random_state = lb.port_overrides.get(&8080).expect("random override");
        assert!(
            !random_state.wrr_state.is_active(),
            "non-WRR port override must leave WRR lane inactive"
        );

        let wrr_state = lb.port_overrides.get(&9090).expect("wrr override");
        assert!(wrr_state.wrr_state.is_active());
        assert_eq!(wrr_state.wrr_state.target_len, targets.len());
    }

    #[test]
    fn recovered_target_does_not_require_wrr_invalidate_flag() {
        // Schedules are fingerprint-pure for a LoadBalancer generation. Recovery
        // must not depend on a racy invalidate boolean; restoring a previously
        // seen healthy set must reuse the cached schedule (hit, not rebuild).
        let targets = vec![
            make_target("10.0.0.1", 8080),
            make_target("10.0.0.2", 8080),
            make_target("10.0.0.3", 8080),
        ];
        let lb = LoadBalancer::new(
            "upstream-wrr-recovery",
            LoadBalancerAlgorithm::WeightedRoundRobin,
            &targets,
            None,
        );

        let all = HealthBitset::all(targets.len());
        let _ = lb.select_wrr_bitset(&all, &lb.wrr_state);
        let (_, rebuilds_after_full) = lb.wrr_state.cache_stats();
        assert!(rebuilds_after_full >= 1);

        let mut without_first = HealthBitset::all(targets.len());
        without_first.clear(0);
        let _ = lb.select_wrr_bitset(&without_first, &lb.wrr_state);
        let (hits_before, rebuilds_before) = lb.wrr_state.cache_stats();

        // Recovery restores the full healthy set — must hit the cached schedule.
        let _ = lb.select_wrr_bitset(&all, &lb.wrr_state);
        let (hits_after, rebuilds_after) = lb.wrr_state.cache_stats();
        assert_eq!(
            rebuilds_after, rebuilds_before,
            "restoring a cached fingerprint must not publish a new schedule"
        );
        assert!(
            hits_after > hits_before,
            "restored full healthy set must be a steady cache hit"
        );

        // Latency reset remains independent of WRR cache state.
        lb.reset_recovered_target_latency(&targets[0]);
    }

    /// Consistent hash with targets produces a non-empty ring and selects
    /// deterministically for the same key.
    #[test]
    fn consistent_hash_deterministic_selection() {
        let targets = vec![
            make_target("10.0.0.1", 8080),
            make_target("10.0.0.2", 8080),
            make_target("10.0.0.3", 8080),
        ];
        let lb = LoadBalancer::new(
            "upstream-ch",
            LoadBalancerAlgorithm::ConsistentHashing,
            &targets,
            None,
        );
        // 3 targets * 150 vnodes = 450 ring entries
        assert_eq!(lb.hash_ring.len(), 450);

        // Same key must always select the same target
        let first = lb.select("user-123", None).unwrap();
        for _ in 0..100 {
            let again = lb.select("user-123", None).unwrap();
            assert_eq!(first.target.host, again.target.host);
            assert_eq!(first.target.port, again.target.port);
        }
    }

    /// Public `select()` with consistent hashing where all targets are marked
    /// unhealthy via `HealthContext`. The method should rebuild an all-target
    /// bitset and return `Some(... is_fallback: true)`.
    #[test]
    fn consistent_hash_all_unhealthy_select_returns_fallback() {
        let targets = vec![
            make_target("10.0.0.1", 8080),
            make_target("10.0.0.2", 8080),
            make_target("10.0.0.3", 8080),
        ];
        let lb = LoadBalancer::new(
            "upstream-ch",
            LoadBalancerAlgorithm::ConsistentHashing,
            &targets,
            None,
        );

        // Mark every target as active-unhealthy.
        let active_unhealthy = ActiveUnhealthyTargets::new();
        for t in &targets {
            active_unhealthy.insert(target_key("upstream-ch", t), 1);
        }
        let health = HealthContext {
            active_unhealthy: &active_unhealthy,
            proxy_passive: None,
            max_ejection_percent: None,
            min_health_percent: None,
        };

        let result = lb.select("some-key", Some(&health));
        let selection = result.expect("all-unhealthy should still return a fallback target");
        assert!(
            selection.is_fallback,
            "selection must be flagged as fallback when all targets are unhealthy"
        );

        // Determinism: same key always picks the same fallback target.
        for _ in 0..50 {
            let again = lb
                .select("some-key", Some(&health))
                .expect("fallback must be stable");
            assert_eq!(selection.target.host, again.target.host);
            assert_eq!(selection.target.port, again.target.port);
            assert!(again.is_fallback);
        }
    }

    /// Public `select()` with >128 targets exercises the Vec-based fallback
    /// path for consistent hashing when all targets are unhealthy.
    #[test]
    fn consistent_hash_all_unhealthy_vec_fallback_returns_fallback() {
        let target_count = 130; // exceeds MAX_BITSET_TARGETS (128)
        let targets: Vec<UpstreamTarget> = (0..target_count)
            .map(|i| make_target(&format!("10.0.{}.{}", i / 256, i % 256), 8080))
            .collect();
        let lb = LoadBalancer::new(
            "upstream-large",
            LoadBalancerAlgorithm::ConsistentHashing,
            &targets,
            None,
        );
        assert!(!lb.hash_ring.is_empty());

        // Mark every target as active-unhealthy.
        let active_unhealthy = ActiveUnhealthyTargets::new();
        for t in &targets {
            active_unhealthy.insert(target_key("upstream-large", t), 1);
        }
        let health = HealthContext {
            active_unhealthy: &active_unhealthy,
            proxy_passive: None,
            max_ejection_percent: None,
            min_health_percent: None,
        };

        let result = lb.select("vec-key", Some(&health));
        let selection =
            result.expect("Vec fallback should return a target even when all unhealthy");
        assert!(
            selection.is_fallback,
            "Vec fallback selection must be flagged as fallback"
        );

        // Determinism across repeated calls.
        for _ in 0..50 {
            let again = lb
                .select("vec-key", Some(&health))
                .expect("Vec fallback must be stable");
            assert_eq!(selection.target.host, again.target.host);
            assert_eq!(selection.target.port, again.target.port);
            assert!(again.is_fallback);
        }
    }

    // ── PASSTHROUGH (loadBalancer.simple=PASSTHROUGH) ──────────────────

    /// `Passthrough` builds no hash ring / WRR state and selects like
    /// round-robin via the public `select()` (the orig-dst match lives in
    /// `select_passthrough`, not `select`).
    #[test]
    fn passthrough_algorithm_constructs_like_round_robin() {
        let targets = vec![make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)];
        let lb = LoadBalancer::new(
            "upstream-pt",
            LoadBalancerAlgorithm::Passthrough,
            &targets,
            None,
        );
        assert!(lb.hash_ring.is_empty(), "Passthrough must have empty ring");
        // select() (the LB fallback) still returns a target, RR-style.
        assert!(lb.select("ignored", None).is_some());
    }

    /// orig-dst matching a pool target selects exactly that target, bypassing
    /// round-robin (repeated calls always return the matched target).
    #[test]
    fn passthrough_matches_pool_target_and_bypasses_rr() {
        let targets = vec![make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)];
        let lb = LoadBalancer::new(
            "upstream-pt",
            LoadBalancerAlgorithm::Passthrough,
            &targets,
            None,
        );
        let orig: std::net::SocketAddr = "10.0.0.2:8080".parse().unwrap();
        for _ in 0..20 {
            let target = lb
                .select_passthrough(orig, None, None, None)
                .expect("orig-dst matches a pool target");
            assert_eq!(target.host, "10.0.0.2");
            assert_eq!(target.port, 8080);
        }
    }

    /// orig-dst that matches no pool target returns `None` (caller falls back
    /// to round-robin). Both a wrong IP and a wrong port miss.
    #[test]
    fn passthrough_unmatched_orig_dst_returns_none() {
        let targets = vec![make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)];
        let lb = LoadBalancer::new(
            "upstream-pt",
            LoadBalancerAlgorithm::Passthrough,
            &targets,
            None,
        );
        // Wrong IP.
        let wrong_ip: std::net::SocketAddr = "10.9.9.9:8080".parse().unwrap();
        assert!(lb.select_passthrough(wrong_ip, None, None, None).is_none());
        // Right IP, wrong port.
        let wrong_port: std::net::SocketAddr = "10.0.0.1:9999".parse().unwrap();
        assert!(
            lb.select_passthrough(wrong_port, None, None, None)
                .is_none()
        );
    }

    /// An IPv4-mapped-IPv6 capture of an IPv4 target host still matches
    /// (canonicalized the same way the mesh VIP / by-workload keys are).
    #[test]
    fn passthrough_matches_ipv4_mapped_ipv6_capture() {
        let targets = vec![make_target("10.0.0.5", 8080)];
        let lb = LoadBalancer::new(
            "upstream-pt",
            LoadBalancerAlgorithm::Passthrough,
            &targets,
            None,
        );
        // ::ffff:10.0.0.5 is the IPv4-mapped form of 10.0.0.5.
        let mapped: std::net::SocketAddr = "[::ffff:10.0.0.5]:8080".parse().unwrap();
        let target = lb
            .select_passthrough(mapped, None, None, None)
            .expect("mapped-IPv6 capture matches the IPv4 target");
        assert_eq!(target.host, "10.0.0.5");
    }

    /// A passthrough-selected target that is active-unhealthy returns `None`
    /// (caller falls back to round-robin among healthy targets).
    #[test]
    fn passthrough_unhealthy_target_falls_back() {
        let targets = vec![make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)];
        let lb = LoadBalancer::new(
            "upstream-pt",
            LoadBalancerAlgorithm::Passthrough,
            &targets,
            None,
        );
        // Eject the orig-dst target via active health.
        let active_unhealthy = ActiveUnhealthyTargets::new();
        active_unhealthy.insert(target_key("upstream-pt", &targets[1]), 1);
        let health = HealthContext {
            active_unhealthy: &active_unhealthy,
            proxy_passive: None,
            max_ejection_percent: None,
            min_health_percent: None,
        };
        let orig: std::net::SocketAddr = "10.0.0.2:8080".parse().unwrap();
        assert!(
            lb.select_passthrough(orig, None, None, Some(&health))
                .is_none(),
            "an ejected orig-dst target must not be passthrough-selected"
        );
        // A healthy orig-dst target on the same upstream still passes through.
        let healthy_orig: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let target = lb
            .select_passthrough(healthy_orig, None, None, Some(&health))
            .expect("healthy orig-dst still passes through");
        assert_eq!(target.host, "10.0.0.1");
    }

    /// Passthrough composes with subset scoping: a match must be a member of
    /// the named subset, and an orig-dst outside the subset misses.
    #[test]
    fn passthrough_respects_subset_scope() {
        let mut t_v1 = make_target("10.0.0.1", 8080);
        t_v1.tags.insert("version".to_string(), "v1".to_string());
        let mut t_v2 = make_target("10.0.0.2", 8080);
        t_v2.tags.insert("version".to_string(), "v2".to_string());
        let targets = vec![t_v1, t_v2];
        let subsets = vec![SubsetDefinition {
            name: "v1".to_string(),
            labels: HashMap::from([("version".to_string(), "v1".to_string())]),
            traffic_policy: None,
        }];
        let lb = LoadBalancer::with_subsets(
            "upstream-pt",
            LoadBalancerAlgorithm::Passthrough,
            &targets,
            None,
            Some(&subsets),
        );
        // In-subset orig-dst matches.
        let in_subset: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let target = lb
            .select_passthrough(in_subset, None, Some("v1"), None)
            .expect("in-subset orig-dst matches");
        assert_eq!(target.host, "10.0.0.1");
        // Out-of-subset orig-dst (the v2 target) misses when scoped to v1.
        let out_subset: std::net::SocketAddr = "10.0.0.2:8080".parse().unwrap();
        assert!(
            lb.select_passthrough(out_subset, None, Some("v1"), None)
                .is_none(),
            "orig-dst outside the named subset must miss"
        );
    }
}
