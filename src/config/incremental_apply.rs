//! Shared incremental config application helpers.
//!
//! CP mode, ConfigSync, and xDS stream-local snapshots all consume the same
//! database delta shape. Keep the retain/upsert behavior centralized so those
//! paths cannot drift as resource types evolve.

use std::collections::{HashMap, HashSet};

use crate::config::db_loader::{IncrementalResult, NamespacedResourceId};
use crate::config::types::GatewayConfig;

/// Apply an incremental result to a config snapshot in-place.
///
/// Removes deleted resources by `(namespace, id)`, upserts added/modified
/// resources by `(namespace, id)`, and updates `loaded_at` to the delta's poll
/// timestamp.
pub(crate) fn apply_incremental_to_config_snapshot(
    config: &mut GatewayConfig,
    result: IncrementalResult,
) {
    config.loaded_at = result.poll_timestamp;
    apply_incremental_resources(config, result);
}

/// Apply per-namespace partitions of one poll in a single pass, so a resource
/// collection is scanned and indexed at most once however many namespaces
/// changed (issue #8260).
///
/// Equal to calling [`apply_incremental_to_config_snapshot`] once per partition
/// in the given order, PROVIDED that every row and removal key in a partition
/// belongs to that partition's namespace: one partition's removals can then
/// never touch a row another one upserts. The CP's per-namespace partitioner
/// guarantees it.
pub(crate) fn apply_incremental_partitions_to_config_snapshot<'a>(
    config: &mut GatewayConfig,
    partitions: impl IntoIterator<Item = &'a IncrementalResult>,
) {
    let mut partitions = partitions.into_iter();
    let Some(first) = partitions.next() else {
        return;
    };
    let mut merged = first.clone();
    for partition in partitions {
        merge_incremental(&mut merged, partition);
    }
    apply_incremental_to_config_snapshot(config, merged);
}

fn merge_incremental(merged: &mut IncrementalResult, next: &IncrementalResult) {
    // Exhaustive, so a new resource kind cannot be dropped silently here.
    let IncrementalResult {
        added_or_modified_proxies,
        removed_proxy_ids,
        added_or_modified_consumers,
        removed_consumer_ids,
        added_or_modified_plugin_configs,
        removed_plugin_config_ids,
        added_or_modified_upstreams,
        removed_upstream_ids,
        sequence_cursor,
        poll_timestamp,
    } = next;
    merged
        .added_or_modified_proxies
        .extend_from_slice(added_or_modified_proxies);
    merged
        .removed_proxy_ids
        .extend_from_slice(removed_proxy_ids);
    merged
        .added_or_modified_consumers
        .extend_from_slice(added_or_modified_consumers);
    merged
        .removed_consumer_ids
        .extend_from_slice(removed_consumer_ids);
    merged
        .added_or_modified_plugin_configs
        .extend_from_slice(added_or_modified_plugin_configs);
    merged
        .removed_plugin_config_ids
        .extend_from_slice(removed_plugin_config_ids);
    merged
        .added_or_modified_upstreams
        .extend_from_slice(added_or_modified_upstreams);
    merged
        .removed_upstream_ids
        .extend_from_slice(removed_upstream_ids);
    merged.sequence_cursor = merged.sequence_cursor.max(*sequence_cursor);
    merged.poll_timestamp = *poll_timestamp;
}

fn apply_incremental_resources(config: &mut GatewayConfig, result: IncrementalResult) {
    let removed_plugins = removal_keys(&result.removed_plugin_config_ids);

    remove_by_namespace_and_id(
        &mut config.proxies,
        &removal_keys(&result.removed_proxy_ids),
        |proxy| (proxy.namespace.as_str(), proxy.id.as_str()),
    );
    remove_by_namespace_and_id(
        &mut config.consumers,
        &removal_keys(&result.removed_consumer_ids),
        |consumer| (consumer.namespace.as_str(), consumer.id.as_str()),
    );
    remove_by_namespace_and_id(&mut config.plugin_configs, &removed_plugins, |plugin| {
        (plugin.namespace.as_str(), plugin.id.as_str())
    });
    remove_by_namespace_and_id(
        &mut config.upstreams,
        &removal_keys(&result.removed_upstream_ids),
        |upstream| (upstream.namespace.as_str(), upstream.id.as_str()),
    );

    // IDs are unique per namespace only — key every resource-type upsert by
    // `(namespace, id)` so a tenant update cannot overwrite a same-ID resource
    // belonging to another namespace.
    upsert_by_namespace_and_id(
        &mut config.proxies,
        result.added_or_modified_proxies,
        |proxy| proxy.namespace.as_str(),
        |proxy| proxy.id.as_str(),
    );
    // Prune associations to removed plugin configs AFTER upserting proxies so
    // a combined delta carrying both a modified proxy and a deleted plugin
    // cannot leave a dangling association on the upserted proxy.
    if !removed_plugins.is_empty() {
        for proxy in &mut config.proxies {
            proxy.plugins.retain(|assoc| {
                !removed_plugins
                    .contains(&(proxy.namespace.as_str(), assoc.plugin_config_id.as_str()))
            });
        }
    }
    upsert_by_namespace_and_id(
        &mut config.consumers,
        result.added_or_modified_consumers,
        |consumer| consumer.namespace.as_str(),
        |consumer| consumer.id.as_str(),
    );
    upsert_by_namespace_and_id(
        &mut config.plugin_configs,
        result.added_or_modified_plugin_configs,
        |plugin| plugin.namespace.as_str(),
        |plugin| plugin.id.as_str(),
    );
    upsert_by_namespace_and_id(
        &mut config.upstreams,
        result.added_or_modified_upstreams,
        |upstream| upstream.namespace.as_str(),
        |upstream| upstream.id.as_str(),
    );
}

fn removal_keys(removed: &[NamespacedResourceId]) -> HashSet<(&str, &str)> {
    removed
        .iter()
        .map(|key| (key.namespace.as_str(), key.id.as_str()))
        .collect()
}

fn remove_by_namespace_and_id<T>(
    existing: &mut Vec<T>,
    removed: &HashSet<(&str, &str)>,
    get_key: impl Fn(&T) -> (&str, &str),
) {
    if !removed.is_empty() {
        existing.retain(|item| !removed.contains(&get_key(item)));
    }
}

fn upsert_by_namespace_and_id<T, FNs, FId>(
    existing: &mut Vec<T>,
    updates: Vec<T>,
    get_namespace: FNs,
    get_id: FId,
) where
    FNs: Fn(&T) -> &str,
    FId: Fn(&T) -> &str,
{
    // Indexing copies every existing key, so an untouched collection must not
    // pay for it.
    if updates.is_empty() {
        return;
    }
    #[cfg(test)]
    record_index_build::<T>();

    let mut index: HashMap<(String, String), usize> = existing
        .iter()
        .enumerate()
        .map(|(i, item)| {
            (
                (get_namespace(item).to_string(), get_id(item).to_string()),
                i,
            )
        })
        .collect();

    for item in updates {
        let key = (get_namespace(&item).to_string(), get_id(&item).to_string());
        if let Some(&pos) = index.get(&key) {
            existing[pos] = item;
        } else {
            let pos = existing.len();
            existing.push(item);
            index.insert(key, pos);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Resource type of every upsert index built on this thread, in order.
    static INDEX_BUILDS: std::cell::RefCell<Vec<&'static str>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn record_index_build<T>() {
    INDEX_BUILDS.with_borrow_mut(|builds| builds.push(std::any::type_name::<T>()));
}

/// Take the resource types indexed on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_index_builds() -> Vec<&'static str> {
    INDEX_BUILDS.take()
}
