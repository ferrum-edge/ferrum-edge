use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::proto;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XdsConfigFingerprint(Arc<str>);

impl XdsConfigFingerprint {
    pub(crate) fn new(value: String) -> Self {
        Self(Arc::from(value))
    }
}

// `proto::Any` is Ferrum's minimal wire-compatible xDS surface, not the
// generated `google.protobuf.Any` type.
/// One xDS resource encoded as an Any payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdsResource {
    pub name: String,
    pub type_url: String,
    pub version: String,
    pub value: Vec<u8>,
}

impl XdsResource {
    pub fn to_any(&self) -> proto::Any {
        proto::Any {
            type_url: self.type_url.clone(),
            value: self.value.clone(),
        }
    }

    pub fn to_delta_resource(&self) -> proto::Resource {
        proto::Resource {
            version: self.version.clone(),
            resource: Some(self.to_any()),
            name: self.name.clone(),
            aliases: Vec::new(),
        }
    }
}

/// Full xDS snapshot for one node ID. Node ID is a security boundary:
/// snapshots are never shared across nodes even when their resources happen
/// to be byte-identical. Streams of one node share one only when they declared
/// the same capabilities, workload identity, and waypoint name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdsSnapshot {
    pub node_id: String,
    pub version: String,
    resources_by_type: HashMap<String, Vec<XdsResource>>,
}

impl XdsSnapshot {
    pub fn new(node_id: String, version: String, resources: Vec<XdsResource>) -> Self {
        let mut resources_by_type: HashMap<String, Vec<XdsResource>> = HashMap::new();
        for resource in resources {
            resources_by_type
                .entry(resource.type_url.clone())
                .or_default()
                .push(resource);
        }
        for resources in resources_by_type.values_mut() {
            resources.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Self {
            node_id,
            version,
            resources_by_type,
        }
    }

    pub fn resources(&self, type_url: &str) -> &[XdsResource] {
        self.resources_by_type
            .get(type_url)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// The resources of `type_url` a subscription selects, in snapshot order.
    /// Borrowed: a payload is copied only when it is put on the wire.
    pub fn filtered_resources<'a>(
        &'a self,
        type_url: &str,
        names: &'a [String],
        wildcard: bool,
    ) -> impl Iterator<Item = &'a XdsResource> + use<'a> {
        // A subscription to nothing must not scan the snapshot.
        let resources: &'a [XdsResource] = if !wildcard && names.is_empty() {
            &[]
        } else {
            self.resources(type_url)
        };
        let wanted: Option<HashSet<&str>> =
            (!wildcard).then(|| names.iter().map(String::as_str).collect());
        resources.iter().filter(move |resource| {
            wanted
                .as_ref()
                .is_none_or(|wanted| wanted.contains(resource.name.as_str()))
        })
    }

    pub fn removed_resource_names(&self, next: &Self, type_url: &str) -> Vec<String> {
        let next_names: HashSet<String> = next
            .resources(type_url)
            .iter()
            .map(|resource| resource.name.clone())
            .collect();
        let mut removed: Vec<String> = self
            .resources(type_url)
            .iter()
            .filter_map(|resource| {
                if next_names.contains(&resource.name) {
                    None
                } else {
                    Some(resource.name.clone())
                }
            })
            .collect();
        removed.sort();
        removed
    }
}

/// Snapshot cache shared by the ADS streams.
///
/// Each entry is keyed by everything that shapes a snapshot except the config
/// itself: the node state key plus the capabilities, workload identity, and
/// waypoint name the stream declared (issue #8088). Streams with the same key
/// share one `Arc<XdsSnapshot>`; streams of one node that declared different
/// ones never see each other's. The config fingerprint stored with the entry
/// decides whether it is current, so a config change needs no explicit
/// invalidation.
#[derive(Default)]
pub struct XdsSnapshotCache {
    // ADS is gated by FERRUM_XDS_ENABLED and Phase B keeps node cardinality low.
    // Use DashMap's default sharding here; revisit with util::sharding when
    // mesh node counts become hot-path scale in later phases.
    snapshots: DashMap<String, CachedXdsSnapshot>,
    /// Number of live streams using each key. The entry is evicted when the
    /// last of them ends or moves to another key.
    active_keys: DashMap<String, usize>,
}

struct CachedXdsSnapshot {
    fingerprint: Option<XdsConfigFingerprint>,
    snapshot: Arc<XdsSnapshot>,
}

impl XdsSnapshotCache {
    pub fn new() -> Self {
        Self {
            snapshots: DashMap::new(),
            active_keys: DashMap::new(),
        }
    }

    /// Count one more live stream on `cache_key`. Call before the stream reads
    /// or inserts a snapshot under that key, and pair with one
    /// [`Self::release_key`].
    pub fn retain_key(&self, cache_key: &str) {
        match self.active_keys.entry(cache_key.to_string()) {
            Entry::Occupied(mut entry) => *entry.get_mut() += 1,
            Entry::Vacant(entry) => {
                entry.insert(1);
            }
        }
    }

    /// Count one live stream less on `cache_key`, and evict its snapshot when
    /// that was the last one. Returns `true` when it was.
    ///
    /// The eviction runs under the key's `active_keys` lock, so a successor
    /// that retains the same key concurrently waits for it and can never have
    /// the snapshot it inserts afterwards removed by its predecessor.
    pub fn release_key(&self, cache_key: &str) -> bool {
        match self.active_keys.entry(cache_key.to_string()) {
            Entry::Occupied(mut entry) if *entry.get() > 1 => {
                *entry.get_mut() -= 1;
                false
            }
            Entry::Occupied(entry) => {
                self.snapshots.remove(cache_key);
                entry.remove();
                true
            }
            Entry::Vacant(_) => false,
        }
    }

    pub fn get(&self, node_id: &str) -> Option<Arc<XdsSnapshot>> {
        self.snapshots
            .get(node_id)
            .map(|cached| Arc::clone(&cached.snapshot))
    }

    pub(crate) fn get_if_fingerprint(
        &self,
        node_id: &str,
        fingerprint: &XdsConfigFingerprint,
    ) -> Option<Arc<XdsSnapshot>> {
        self.snapshots.get(node_id).and_then(|cached| {
            (cached.fingerprint.as_ref() == Some(fingerprint)).then(|| Arc::clone(&cached.snapshot))
        })
    }

    pub fn insert(&self, snapshot: XdsSnapshot) -> Arc<XdsSnapshot> {
        let node_id = snapshot.node_id.clone();
        let snapshot = Arc::new(snapshot);
        self.snapshots.insert(
            node_id,
            CachedXdsSnapshot {
                fingerprint: None,
                snapshot: Arc::clone(&snapshot),
            },
        );
        snapshot
    }

    pub(crate) fn insert_with_fingerprint_for_key(
        &self,
        cache_key: String,
        snapshot: XdsSnapshot,
        fingerprint: XdsConfigFingerprint,
    ) -> Arc<XdsSnapshot> {
        let snapshot = Arc::new(snapshot);
        self.snapshots.insert(
            cache_key,
            CachedXdsSnapshot {
                fingerprint: Some(fingerprint),
                snapshot: Arc::clone(&snapshot),
            },
        );
        snapshot
    }

    pub fn remove(&self, node_id: &str) -> Option<(String, Arc<XdsSnapshot>)> {
        self.snapshots
            .remove(node_id)
            .map(|(node_id, cached)| (node_id, cached.snapshot))
    }

    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }
}
