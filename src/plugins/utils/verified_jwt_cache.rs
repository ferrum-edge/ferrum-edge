//! Process-wide cache of JWTs whose signature a provider already verified.
//!
//! The cache is an accelerator, never an authority. [`VerifiedTokens::get`]
//! answers only while the exact inputs of an earlier successful verification
//! still hold:
//!
//! - the provider instance, whose issuer, audience, leeway, and token-type
//!   policy are immutable for its lifetime ([`ProviderId`]);
//! - the complete token, signature included, through its SHA-256 (the token
//!   itself is never stored);
//! - the key set, by identity: a rotation, a withdrawal, or any other change of
//!   the JWKS document installs a new one, so every token is verified again
//!   under it. A refresh that reads the same document keeps the instance;
//! - the token's own `exp` / `nbf` window, against the caller's clock.
//!
//! Anything else is a miss, the caller runs the full verification, and that
//! answer is final. A rejected token is never recorded, so a caller without a
//! validly signed token can neither fill the cache nor evict from it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock, Weak};
use std::time::{Duration, Instant};

use moka::Expiry;
use moka::sync::Cache;
use serde_json::Value;

use super::auth_flow::{NumericDateBound, numeric_date_seconds};
use super::introspection_cache::TokenKey;
use super::jwks_store::CachedJwk;

/// Longest token that is looked up or retained. A longer one is not hashed.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// Largest charge for one entry.
pub const MAX_ENTRY_BYTES: usize = 32 * 1024;
/// Default for the charges all entries of the process may add up to
/// (`FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES`).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Largest accepted `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES`.
pub const HARD_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
/// Longest time an entry is retained after the verification that recorded it.
pub const MAX_RETENTION: Duration = Duration::from_secs(15 * 60);

/// How often expired entries are freed when no request touches the cache.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// Charge for an entry before its claims: the key, the entry, and an allowance
/// for the cache's own bookkeeping.
const ENTRY_OVERHEAD_BYTES: usize = 512;
/// Slots of the table that recognizes a token's second verification (256 KiB).
const FINGERPRINT_SLOTS: usize = 64 * 1024;

type KeySet = HashMap<String, CachedJwk>;
type TokenCache = Cache<CacheKey, Arc<Entry>, ahash::RandomState>;

static MAX_TOTAL_BYTES: OnceLock<u64> = OnceLock::new();
static CACHE: LazyLock<TokenCache> =
    LazyLock::new(|| token_cache(max_total_bytes(), MAX_RETENTION));

/// Publish the operator's process-wide limit; `0` turns the cache off. Called
/// once at startup from `crate::startup::initialize_gateway_buffer_budgets`,
/// before any plugin is built. The first call wins.
pub(crate) fn init(max_total_bytes: u64) {
    let _ = MAX_TOTAL_BYTES.set(max_total_bytes);
}

fn max_total_bytes() -> u64 {
    MAX_TOTAL_BYTES
        .get()
        .copied()
        .unwrap_or(DEFAULT_MAX_TOTAL_BYTES)
}

/// The cache itself frees expired entries only while it is being used. Claims
/// must not outlive their deadline on an idle gateway, so the runtime of the
/// first request also sweeps it.
fn token_cache(max_bytes: u64, max_retention: Duration) -> TokenCache {
    let cache = Cache::builder()
        .max_capacity(max_bytes)
        .weigher(|_, entry: &Arc<Entry>| entry.bytes)
        .time_to_live(max_retention)
        .expire_after(UntilTokenExpiry)
        .build_with_hasher(ahash::RandomState::default());
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        let cache = cache.clone();
        runtime.spawn(async move {
            loop {
                tokio::time::sleep(SWEEP_INTERVAL).await;
                // Off the runtime's workers: many entries can expire at once.
                let cache = cache.clone();
                let sweep = tokio::task::spawn_blocking(move || {
                    // Removed entries are dropped a few reclamation epochs
                    // later, and each pass advances by one.
                    for _ in 0..4 {
                        cache.run_pending_tasks();
                    }
                });
                let _ = sweep.await;
            }
        });
    }
    cache
}

/// One provider instance of one plugin generation. Process-unique and never
/// derived from configuration: a verification stands for the whole policy of
/// the provider that ran it, so answering for another provider, or for the same
/// provider under changed policy, would be an authentication bypass.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ProviderId(u64);

impl ProviderId {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(PartialEq, Eq, Hash)]
struct CacheKey {
    provider: ProviderId,
    token: TokenKey,
}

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
    /// Time to `exp` plus the leeway when this was recorded.
    remaining: Duration,
    bytes: u32,
}

impl Entry {
    /// `jsonwebtoken` accepts while `exp >= now - leeway` and
    /// `nbf <= now + leeway`. The stored bounds round inward, so this window
    /// is never wider than the verifier's. Its `now - leeway` is unsigned, so a
    /// clock inside the first `leeway` seconds is left for it to judge.
    fn holds(&self, trusted_keys: &Arc<KeySet>, now: i64, leeway: i64) -> bool {
        self.verified_by.as_ptr() == Arc::as_ptr(trusted_keys)
            && now >= leeway
            && self.expires_at >= now - leeway
            && self
                .not_before
                .is_none_or(|not_before| not_before <= now.saturating_add(leeway))
    }
}

struct UntilTokenExpiry;

impl Expiry<CacheKey, Arc<Entry>> for UntilTokenExpiry {
    fn expire_after_create(
        &self,
        _: &CacheKey,
        entry: &Arc<Entry>,
        _: Instant,
    ) -> Option<Duration> {
        Some(entry.remaining)
    }

    fn expire_after_update(
        &self,
        _: &CacheKey,
        entry: &Arc<Entry>,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        Some(entry.remaining)
    }
}

/// One provider instance's entries in the process-wide cache.
pub struct VerifiedTokens {
    provider: ProviderId,
    leeway: i64,
    /// `None` is the process-wide cache.
    isolated: Option<TokenCache>,
}

impl VerifiedTokens {
    /// `None` while the process-wide limit is `0`. `leeway_secs` must be the
    /// leeway of the verifier whose results are recorded here.
    pub fn new(leeway_secs: u64) -> Option<Self> {
        (max_total_bytes() > 0).then(|| Self::in_cache(None, leeway_secs))
    }

    /// [`Self::new`] with a cache of its own, so a test can fill it.
    #[doc(hidden)]
    pub fn isolated_for_test(leeway_secs: u64, max_bytes: u64, max_retention: Duration) -> Self {
        Self::in_cache(Some(token_cache(max_bytes, max_retention)), leeway_secs)
    }

    fn in_cache(isolated: Option<TokenCache>, leeway_secs: u64) -> Self {
        Self {
            provider: ProviderId::next(),
            // Unrepresentable is unreachable for an admitted configuration; no
            // leeway is the strict reading.
            leeway: i64::try_from(leeway_secs).unwrap_or(0),
            isolated,
        }
    }

    fn cache(&self) -> &TokenCache {
        self.isolated.as_ref().unwrap_or_else(|| &*CACHE)
    }

    fn key(&self, token: &TokenKey) -> CacheKey {
        CacheKey {
            provider: self.provider,
            token: token.clone(),
        }
    }

    /// The digest that names `token`, or `None` when it is too long to cache.
    pub fn digest(token: &str) -> Option<TokenKey> {
        (token.len() <= MAX_TOKEN_BYTES).then(|| TokenKey::from_token(token))
    }

    /// The verified claims, while `trusted_keys` is the key set that verified
    /// them and `now_unix` lies inside the token's validity window.
    pub fn get(
        &self,
        token: &TokenKey,
        trusted_keys: &Arc<KeySet>,
        now_unix: u64,
    ) -> Option<Arc<Value>> {
        let now = i64::try_from(now_unix).ok()?;
        let entry = self.cache().get(&self.key(token))?;
        entry
            .holds(trusted_keys, now, self.leeway)
            .then(|| Arc::clone(&entry.claims))
    }

    /// Record that `verified_by` verified `token` for this provider.
    ///
    /// Best effort: a token without a usable `exp` and an oversized entry are
    /// not retained.
    pub fn insert(
        &self,
        token: &TokenKey,
        claims: &Arc<Value>,
        verified_by: &Arc<KeySet>,
        now_unix: u64,
    ) {
        if let Some(entry) = self.entry(claims, verified_by, now_unix) {
            self.cache().insert(self.key(token), Arc::new(entry));
        }
    }

    fn entry(
        &self,
        claims: &Arc<Value>,
        verified_by: &Arc<KeySet>,
        now_unix: u64,
    ) -> Option<Entry> {
        let now = i64::try_from(now_unix).ok()?;
        let expires_at = numeric_date_seconds(claims.get("exp")?, NumericDateBound::Upper)?;
        let not_before = match claims.get("nbf") {
            Some(nbf) => Some(numeric_date_seconds(nbf, NumericDateBound::Lower)?),
            None => None,
        };
        let remaining = expires_at.saturating_add(self.leeway).saturating_sub(now);
        let bytes = ENTRY_OVERHEAD_BYTES.saturating_add(heap_bytes(claims));
        if bytes > MAX_ENTRY_BYTES {
            return None;
        }
        Some(Entry {
            claims: Arc::clone(claims),
            verified_by: Arc::downgrade(verified_by),
            expires_at,
            not_before,
            remaining: Duration::from_secs(u64::try_from(remaining).ok()?),
            bytes: u32::try_from(bytes).ok()?,
        })
    }

    /// Run the maintenance that frees expired and evicted entries, and return
    /// the charges that remain.
    #[doc(hidden)]
    pub fn sweep_for_test(&self) -> u64 {
        self.cache().run_pending_tasks();
        self.cache().weighted_size()
    }
}

/// Whether `token` was verified before, as far as a lossy table of fingerprints
/// remembers; it does from now on. Callers record repeated tokens only: a token
/// that is used once would otherwise pay for an entry nobody reads and leave
/// its claims in memory. A collision costs one more verification or one more
/// entry.
pub fn verified_recently(token: &TokenKey) -> bool {
    static FINGERPRINTS: [AtomicU32; FINGERPRINT_SLOTS] =
        [const { AtomicU32::new(0) }; FINGERPRINT_SLOTS];
    let [a, b, c, d, e, f, g, h, ..] = *token.digest();
    let slot = u32::from_le_bytes([a, b, c, d]) as usize % FINGERPRINT_SLOTS;
    let fingerprint = u32::from_le_bytes([e, f, g, h]);
    FINGERPRINTS
        .get(slot)
        .is_some_and(|slot| slot.swap(fingerprint, Ordering::Relaxed) == fingerprint)
}

/// Estimated heap bytes behind a parsed JSON value, charging each object for
/// its map nodes.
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
