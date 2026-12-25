//! Selection of the first few candidates of a large set without holding the set.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// Keeps the `limit` candidates with the smallest keys.
///
/// The result is what a stable sort by key followed by `truncate(limit)` gives:
/// candidates with equal keys keep the order they were offered in. At most
/// `limit` candidates are held at any time, and one that cannot be selected is
/// never built.
pub struct BoundedSelection<K, T> {
    limit: usize,
    offered: u64,
    /// The worst selected candidate is at the top.
    selected: BinaryHeap<Ranked<K, T>>,
}

impl<K: Ord, T> BoundedSelection<K, T> {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            offered: 0,
            selected: BinaryHeap::new(),
        }
    }

    /// Offer one candidate. `build` runs only when the candidate is among the
    /// first `limit` of those offered so far.
    pub fn offer(&mut self, key: K, build: impl FnOnce() -> T) {
        let ordinal = self.offered;
        self.offered += 1;
        if self.selected.len() >= self.limit {
            // A tie goes to the earlier candidate, so only a smaller key
            // displaces the worst one.
            if self.selected.peek().is_none_or(|worst| key >= worst.key) {
                return;
            }
            self.selected.pop();
        }
        self.selected.push(Ranked {
            key,
            ordinal,
            value: build(),
        });
    }

    /// The selected candidates, smallest key first.
    pub fn into_sorted_vec(self) -> Vec<T> {
        self.selected
            .into_sorted_vec()
            .into_iter()
            .map(|ranked| ranked.value)
            .collect()
    }
}

struct Ranked<K, T> {
    key: K,
    ordinal: u64,
    value: T,
}

impl<K: Ord, T> Ord for Ranked<K, T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key
            .cmp(&other.key)
            .then_with(|| self.ordinal.cmp(&other.ordinal))
    }
}

impl<K: Ord, T> PartialOrd for Ranked<K, T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: Ord, T> PartialEq for Ranked<K, T> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl<K: Ord, T> Eq for Ranked<K, T> {}
