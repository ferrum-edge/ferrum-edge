//! Bounded cache of JWTs whose signature one provider already verified.
//!
//! The cache is an accelerator, never an authority. [`VerifiedJwtCache::get`]
//! answers only while the exact inputs of an earlier successful verification
//! still hold:
//!
//! - the complete token, signature included, through its SHA-256 (the token
//!   itself is never stored);
//! - the key set, by identity: a refresh, rotation, or withdrawal installs a
//!   new one, so every token is verified again under it;
//! - the token's own `exp` / `nbf` window, re-checked against the caller's
//!   clock.
//!
//! Anything else is a miss, the caller runs the full verification, and that
//! answer is final. A rejected token is never recorded, so a caller without a
//! validly signed token can neither fill the cache nor evict from it. A token
//! is retained from its second verification on: one that is used once would
//! only cost the memory, and the eviction work, of an entry nobody reads.
//!
//! An instance belongs to one provider of one plugin generation. Its issuer,
//! audience, leeway, and token-type policy are immutable for that lifetime,
//! which is why an entry does not repeat them; sharing an instance between
//! providers would be an authentication bypass.

use std::collections::{HashMap, VecDeque};
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use dashmap::DashMap;
use serde_json::Value;

use super::auth_flow::{NumericDateBound, numeric_date_seconds};
use super::introspection_cache::TokenKey;
use super::jwks_store::CachedJwk;

/// Longest token that is looked up or retained. A longer one is not hashed.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// Largest charge for one entry.
pub const MAX_ENTRY_BYTES: usize = 32 * 1024;
/// Entries one provider may retain.
pub const MAX_ENTRIES: usize = 4096;
/// Bytes one provider may retain.
pub const MAX_RETAINED_BYTES: usize = 8 * 1024 * 1024;
/// Bytes every cache in the process may retain together, beyond each one's
/// [`GUARANTEED_BYTES`]. A gateway can carry one provider per route, so the
/// per-provider bound alone would not bound the process.
pub const MAX_PROCESS_RETAINED_BYTES: usize = 64 * 1024 * 1024;
/// Bytes a provider may retain even when other providers hold the whole
/// process budget, so an idle route cannot disable the cache for a busy one.
pub const GUARANTEED_BYTES: usize = 128 * 1024;

/// Slots of the table that recognizes a token's second verification (32 KiB).
const FINGERPRINT_SLOTS: usize = 8192;

/// Entries one insert may examine while it makes room.
const EVICTION_WORK_LIMIT: usize = 16;

static PROCESS_RETAINED_BYTES: AtomicUsize = AtomicUsize::new(0);

type KeySet = HashMap<String, CachedJwk>;

struct Entry {
    claims: Arc<Value>,
    /// The key set that verified the token. Weak, so a retired set's key
    /// material is freed at once; the allocation outlives the last `Weak`, so
    /// its address cannot be reused by a later set.
    verified_by: Weak<KeySet>,
    /// `exp`, a fraction rounded down.
    expires_at: i64,
    /// `nbf`, a fraction rounded up.
    not_before: Option<i64>,
    recently_used: AtomicBool,
}

impl Entry {
    /// `jsonwebtoken` accepts while `exp >= now - leeway` and
    /// `nbf <= now + leeway`. The stored bounds round inward, so this window
    /// is never wider than the verifier's.
    fn holds(&self, trusted_keys: &Arc<KeySet>, now: i64, leeway: i64) -> bool {
        self.verified_by.as_ptr() == Arc::as_ptr(trusted_keys)
            && self.expires_at >= now.saturating_sub(leeway)
            && self
                .not_before
                .is_none_or(|not_before| not_before <= now.saturating_add(leeway))
    }
}

struct Slot {
    key: TokenKey,
    bytes: usize,
}

/// Second-chance queue with one slot per map entry.
#[derive(Default)]
struct Evictor {
    queue: VecDeque<Slot>,
    retained_bytes: usize,
}

impl Evictor {
    fn reserve(&mut self, bytes: usize) -> bool {
        let retained = self.retained_bytes.saturating_add(bytes);
        if self.queue.len() >= MAX_ENTRIES || retained > MAX_RETAINED_BYTES {
            return false;
        }
        let process = PROCESS_RETAINED_BYTES
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        if process > MAX_PROCESS_RETAINED_BYTES && retained > GUARANTEED_BYTES {
            PROCESS_RETAINED_BYTES.fetch_sub(bytes, Ordering::Relaxed);
            return false;
        }
        self.retained_bytes = retained;
        true
    }

    /// Give back `bytes` that an earlier [`Self::reserve`] granted.
    fn release(&mut self, bytes: usize) {
        self.retained_bytes -= bytes;
        PROCESS_RETAINED_BYTES.fetch_sub(bytes, Ordering::Relaxed);
    }
}

impl Drop for Evictor {
    fn drop(&mut self) {
        PROCESS_RETAINED_BYTES.fetch_sub(self.retained_bytes, Ordering::Relaxed);
    }
}

pub struct VerifiedJwtCache {
    /// Built on the first insert: most plugin instances are constructed for
    /// validation or never see a token, and an empty sharded map is not free.
    entries: OnceLock<DashMap<TokenKey, Entry>>,
    shard_amount: usize,
    leeway: i64,
    /// Fingerprints of recently verified tokens, one per slot. Built like
    /// `entries`. Lossy by design: it decides only whether to retain a token,
    /// so a collision costs one more verification or one more entry.
    fingerprints: OnceLock<Box<[AtomicU32]>>,
    /// Held by every map mutation and only ever through `try_lock`: a
    /// contended insert is skipped, and a lookup never touches it.
    evictor: Mutex<Evictor>,
}

impl VerifiedJwtCache {
    /// `leeway_secs` must be the leeway of the verifier whose results are
    /// recorded here.
    pub fn new(shard_amount: usize, leeway_secs: u64) -> Self {
        Self {
            entries: OnceLock::new(),
            shard_amount,
            // Unrepresentable is unreachable for an admitted configuration; no
            // leeway is the strict reading.
            leeway: i64::try_from(leeway_secs).unwrap_or(0),
            fingerprints: OnceLock::new(),
            evictor: Mutex::new(Evictor::default()),
        }
    }

    /// The lookup key for `token`, or `None` when it is too long to cache.
    pub fn key_for(token: &str) -> Option<TokenKey> {
        (token.len() <= MAX_TOKEN_BYTES).then(|| TokenKey::from_token(token))
    }

    /// The verified claims, while `trusted_keys` is the key set that verified
    /// them and `now_unix` lies inside the token's validity window.
    pub fn get(
        &self,
        key: &TokenKey,
        trusted_keys: &Arc<KeySet>,
        now_unix: u64,
    ) -> Option<Arc<Value>> {
        let now = i64::try_from(now_unix).ok()?;
        let entry = self.entries.get()?.get(key)?;
        if !entry.holds(trusted_keys, now, self.leeway) {
            return None;
        }
        // Store only on change: the flag shares a cache line with the entry
        // every worker serving this token reads.
        if !entry.recently_used.load(Ordering::Relaxed) {
            entry.recently_used.store(true, Ordering::Relaxed);
        }
        Some(Arc::clone(&entry.claims))
    }

    /// Whether the token behind `key` was verified here recently. It was from
    /// now on.
    fn verified_before(&self, key: &TokenKey) -> bool {
        let fingerprints = self
            .fingerprints
            .get_or_init(|| (0..FINGERPRINT_SLOTS).map(|_| AtomicU32::new(0)).collect());
        let [a, b, c, d, e, f, g, h, ..] = *key.digest();
        let slot = u32::from_le_bytes([a, b, c, d]) as usize % FINGERPRINT_SLOTS;
        let fingerprint = u32::from_le_bytes([e, f, g, h]);
        fingerprints
            .get(slot)
            .is_some_and(|slot| slot.swap(fingerprint, Ordering::Relaxed) == fingerprint)
    }

    /// Record that `verified_by` verified the token behind `key`.
    ///
    /// Best effort. The first verification of a token, one without a usable
    /// `exp`, an oversized entry, a concurrent insert, and a full cache whose
    /// next entries are all in use each leave the token uncached.
    pub fn insert(
        &self,
        key: &TokenKey,
        claims: &Arc<Value>,
        verified_by: &Arc<KeySet>,
        now_unix: u64,
    ) {
        if !self.verified_before(key) {
            return;
        }
        let Ok(now) = i64::try_from(now_unix) else {
            return;
        };
        let Some(expires_at) = claims
            .get("exp")
            .and_then(|exp| numeric_date_seconds(exp, NumericDateBound::Upper))
        else {
            return;
        };
        let not_before = match claims.get("nbf") {
            None => None,
            Some(nbf) => match numeric_date_seconds(nbf, NumericDateBound::Lower) {
                Some(not_before) => Some(not_before),
                None => return,
            },
        };
        let bytes = size_of::<Entry>()
            .saturating_add(size_of::<TokenKey>())
            .saturating_add(size_of::<Slot>())
            .saturating_add(size_of::<Value>())
            .saturating_add(heap_bytes(claims));
        if bytes > MAX_ENTRY_BYTES {
            return;
        }

        let Ok(mut evictor) = self.evictor.try_lock() else {
            return;
        };
        let entries = self
            .entries
            .get_or_init(|| DashMap::with_shard_amount(self.shard_amount));
        // The same token carries the same claims; only the key set moved on.
        if let Some(mut existing) = entries.get_mut(key) {
            existing.verified_by = Arc::downgrade(verified_by);
            return;
        }
        if !self.make_room(entries, &mut evictor, bytes, verified_by, now) {
            return;
        }
        evictor.queue.push_back(Slot {
            key: key.clone(),
            bytes,
        });
        entries.insert(
            key.clone(),
            Entry {
                claims: Arc::clone(claims),
                verified_by: Arc::downgrade(verified_by),
                expires_at,
                not_before,
                recently_used: AtomicBool::new(false),
            },
        );
    }

    /// Reserve `bytes` for a new entry, examining at most
    /// [`EVICTION_WORK_LIMIT`] entries from the front of the queue. One that
    /// can no longer hit (expired, or verified under a replaced key set) is
    /// removed even when room is left; a live one is removed only to make room,
    /// and not if it was used since its last examination.
    fn make_room(
        &self,
        entries: &DashMap<TokenKey, Entry>,
        evictor: &mut Evictor,
        bytes: usize,
        trusted_keys: &Arc<KeySet>,
        now: i64,
    ) -> bool {
        let mut reserved = evictor.reserve(bytes);
        for _ in 0..EVICTION_WORK_LIMIT {
            let Some(slot) = evictor.queue.pop_front() else {
                break;
            };
            let retain = entries
                .get(&slot.key)
                .filter(|entry| entry.holds(trusted_keys, now, self.leeway))
                .is_some_and(|entry| {
                    reserved || entry.recently_used.swap(false, Ordering::Relaxed)
                });
            if !retain {
                entries.remove(&slot.key);
                evictor.release(slot.bytes);
                reserved = reserved || evictor.reserve(bytes);
            } else if reserved {
                evictor.queue.push_front(slot);
                break;
            } else {
                evictor.queue.push_back(slot);
            }
        }
        reserved
    }

    /// Retained entry count. Test-only visibility for the bounds.
    #[doc(hidden)]
    pub fn entries_for_test(&self) -> usize {
        self.entries.get().map_or(0, DashMap::len)
    }

    /// Retained bytes. Test-only visibility for the bounds.
    #[doc(hidden)]
    pub fn retained_bytes_for_test(&self) -> usize {
        self.evictor
            .lock()
            .map_or(0, |evictor| evictor.retained_bytes)
    }
}

/// Heap bytes behind a parsed JSON value, charging each object for its map
/// nodes. An estimate that errs high for the small objects a JWT carries.
fn heap_bytes(value: &Value) -> usize {
    const MEMBER_BYTES: usize = size_of::<String>() + size_of::<Value>();
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(text) => text.capacity(),
        Value::Array(items) => {
            items.capacity() * size_of::<Value>() + items.iter().map(heap_bytes).sum::<usize>()
        }
        Value::Object(members) => {
            (8 + 2 * members.len()) * MEMBER_BYTES
                + members
                    .iter()
                    .map(|(name, value)| name.capacity() + heap_bytes(value))
                    .sum::<usize>()
        }
    }
}
