//! `BoundedSelection` must select what a stable sort and a truncate select.

use ferrum_edge::util::bounded_selection::BoundedSelection;

/// Returns the selection and how many candidates were built.
fn select(keys: &[u64], limit: usize) -> (Vec<(u64, usize)>, usize) {
    let mut selection = BoundedSelection::new(limit);
    let mut built = 0;
    for (position, key) in keys.iter().enumerate() {
        selection.offer(*key, || {
            built += 1;
            (*key, position)
        });
    }
    (selection.into_sorted_vec(), built)
}

fn sort_then_truncate(keys: &[u64], limit: usize) -> Vec<(u64, usize)> {
    let mut all: Vec<(u64, usize)> = keys
        .iter()
        .enumerate()
        .map(|(position, key)| (*key, position))
        .collect();
    all.sort_by_key(|(key, _)| *key);
    all.truncate(limit);
    all
}

#[test]
fn selection_matches_a_stable_sort_and_truncate() {
    let ascending: Vec<u64> = (0..200).collect();
    let descending: Vec<u64> = (0..200).rev().collect();
    // 7919 is prime to 200, so this is a permutation.
    let shuffled: Vec<u64> = (0..200).map(|i| (i * 7919) % 200).collect();
    let tied = vec![5; 200];
    let mixed: Vec<u64> = (0..200).map(|i| (i * 7919) % 200 / 25).collect();
    for keys in [ascending, descending, shuffled, tied, mixed, Vec::new()] {
        for limit in [0, 1, 2, 64, 199, 200, 500] {
            assert_eq!(
                select(&keys, limit).0,
                sort_then_truncate(&keys, limit),
                "limit {limit}, keys {keys:?}"
            );
        }
    }
}

#[test]
fn a_candidate_that_cannot_be_selected_is_not_built() {
    let ascending: Vec<u64> = (0..10_000).collect();
    assert_eq!(select(&ascending, 64).1, 64);
    assert_eq!(select(&[1; 10_000], 64).1, 64);
    assert_eq!(select(&ascending, 0).1, 0);
}
