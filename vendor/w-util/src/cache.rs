//! In-memory **TTL cache** — the faithful superset of the
//! `Mutex<HashMap<K, (V, Instant)>>` + hand-rolled-expiry pattern that ~10
//! fleet projects each re-implement, **plus the unbounded-growth leak fix** most
//! of those copies are missing.
//!
//! ## The pattern this folds (survey)
//!
//! A workspace survey found the same tiny TTL map open-coded over and over, with
//! the SAME core (`HashMap<K, (V, expiry/insert-Instant)>` guarded by a lock) but
//! divergent edges:
//!
//! | consumer | TTL style | clock | bound / sweep | lock |
//! |----------|-----------|-------|---------------|------|
//! | w-maas `result_cache` / `affinity` / `scheduler*` | **store-time, per-insert** (`put(k,v,ttl)`) | `Instant` | full `retain` sweep on *every* get (O(n)/access) | std `Mutex` (in `async_trait`) |
//! | w-radar `geoip` | store-time, **construction-default** ttl | `Instant` | capacity-**triggered** sweep at 10 000 | tokio `Mutex` |
//! | omnitranslate `bearer_cache` | store-time, fixed 60s | `Instant` | capacity-triggered sweep at 10 000 | std `Mutex` |
//! | w-search `engine` | store-time, per-insert | `DateTime<Utc>` | **lazy-removes only the accessed key → LEAKS** | std `Mutex` |
//! | w-monitor `heartbeat` | construction-default ttl, checked at read | `Instant` | full `retain` sweep (separate) | std `Mutex` |
//! | legacy consumer `MemoryCache` | construction-default ttl, checked at read | `Instant` | **hard capacity**, evict-oldest on insert | (external lock) |
//! | omni-nvr `FrameCache` | **read-time** (`get_fresh(k, max_age)`) | `Instant` | none (bounded by camera count) | std `Mutex` |
//! | legacy consumer `alerts` cooldown | store-time set (`V = ()`) | `Instant` | explicit `retain` cleanup | tokio `Mutex` |
//!
//! ## The leak class this FIXES
//!
//! The genuinely-dangerous copies (notably **w-search**) only prune the *one key
//! they happen to look up* (`get` on an expired key removes that key). A key that
//! is written once and **never queried again** is never visited, so its slot
//! lives forever — the map grows without bound under churning keys. The others
//! avoid this only by paying an O(n) `retain` sweep on *every* access. This cache
//! gives both a cheap incremental cleanup (`get` drops the expired entry it
//! touches) **and** an explicit, batchable [`TtlCache::prune_expired`] (+ an
//! optional hard [`capacity`](TtlCache::with_capacity) bound) so a never-re-read
//! key is *always* reclaimable without a full scan per request.
//!
//! ## Covering BOTH TTL styles
//!
//! - **store-time** — expiry is fixed when the value is written. Use
//!   [`TtlCache::new`] (a construction-default TTL) + [`insert`](TtlCache::insert),
//!   or pass a per-write TTL with [`insert_with_ttl`](TtlCache::insert_with_ttl).
//!   [`get`](TtlCache::get) returns `None` once that expiry passes.
//! - **read-time** — the caller supplies the freshness window *at read*. Build
//!   with [`TtlCache::read_time`] (entries never store-expire) and read with
//!   [`get_fresh`](TtlCache::get_fresh)`(k, max_age)`. [`peek`](TtlCache::peek)
//!   returns the value ignoring every expiry (the omni-nvr "latest frame" get).
//!
//! ## Determinism
//!
//! Time comes from a [`Clock`]; the default [`SystemClock`] reads `Instant::now`.
//! Tests inject a [`ManualClock`] and `advance()` it — no `sleep`, fully
//! deterministic even under `--test-threads=1`.
//!
//! ## std-only (with one opt-in)
//!
//! The default `cache` feature is **std-only, zero-dep** (sync [`TtlCache`]). The
//! sync cache is safe to use from async code: its critical section is pure memory
//! and never spans an `.await`, so a `std::sync::Mutex` is the *correct* lock
//! there (the surveyed tokio-`Mutex` copies hold the lock across nothing). The
//! only opt-in is feature `cache-async`, which pulls `tokio` (the `sync` feature
//! only) for a thin [`AsyncTtlCache`] handle that consumers already storing their
//! cache behind a `tokio::sync::Mutex` can drop in.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Clock — injectable monotonic time for deterministic tests.
// ---------------------------------------------------------------------------

/// A monotonic clock source. The cache reads time only through this trait so
/// tests can drive expiry deterministically with a [`ManualClock`].
pub trait Clock: Send + Sync {
    /// The current monotonic instant.
    fn now(&self) -> Instant;
}

/// Real wall-monotonic clock — `Instant::now()`. The default for every
/// constructor that does not take an explicit clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[inline]
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A hand-advanced clock for deterministic tests. Cheap to [`Clone`] (the offset
/// is shared) so a test can keep a handle to `advance()` while the cache owns a
/// copy. std-only; never sleeps.
#[derive(Debug, Clone)]
pub struct ManualClock {
    base: Instant,
    offset: Arc<Mutex<Duration>>,
}

impl ManualClock {
    /// A clock pinned to "now", at offset zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
            offset: Arc::new(Mutex::new(Duration::ZERO)),
        }
    }

    /// Move the clock forward by `delta`.
    pub fn advance(&self, delta: Duration) {
        let mut off = self.offset.lock().expect("manual clock poisoned");
        *off += delta;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        let off = *self.offset.lock().expect("manual clock poisoned");
        self.base + off
    }
}

// ---------------------------------------------------------------------------
// Core store (lock-free; every method that cares about time takes `now`).
// Shared by the sync and async wrappers so the expiry/eviction logic lives once.
// ---------------------------------------------------------------------------

struct Entry<V> {
    value: V,
    /// When the value was written (for read-time freshness).
    inserted: Instant,
    /// Store-time expiry. `None` = this entry never store-expires.
    expires_at: Option<Instant>,
    /// Monotonic write order, used as the unambiguous "oldest" key for
    /// capacity eviction (an `Instant` can tie when two writes land in the same
    /// tick; a sequence cannot).
    seq: u64,
}

#[inline]
fn is_expired<V>(entry: &Entry<V>, now: Instant) -> bool {
    matches!(entry.expires_at, Some(exp) if exp <= now)
}

struct Store<K, V> {
    map: HashMap<K, Entry<V>>,
    default_ttl: Option<Duration>,
    capacity: Option<usize>,
    next_seq: u64,
}

impl<K: Hash + Eq + Clone, V: Clone> Store<K, V> {
    fn new(default_ttl: Option<Duration>, capacity: Option<usize>) -> Self {
        Self {
            map: HashMap::new(),
            default_ttl,
            capacity,
            next_seq: 0,
        }
    }

    /// Insert `value` for `key`, expiring after `ttl` (`None` → never
    /// store-expires). Returns the previously-stored value, if any. After a
    /// *new* key pushes the map over `capacity`, expired entries are pruned
    /// first and, if still over, the oldest-written entries are evicted.
    fn insert_at(&mut self, now: Instant, key: K, value: V, ttl: Option<Duration>) -> Option<V> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let entry = Entry {
            value,
            inserted: now,
            expires_at: ttl.map(|t| now + t),
            seq,
        };
        let old = self.map.insert(key, entry).map(|e| e.value);

        if old.is_none() {
            if let Some(cap) = self.capacity {
                if self.map.len() > cap {
                    // Cheap first: drop everything already dead (the radar /
                    // omnitranslate capacity-triggered sweep).
                    self.prune_at(now);
                    // Still over a hard cap → evict oldest-written (legacy consumer).
                    while self.map.len() > cap {
                        let Some(oldest) = self
                            .map
                            .iter()
                            .min_by_key(|(_, e)| e.seq)
                            .map(|(k, _)| k.clone())
                        else {
                            break;
                        };
                        self.map.remove(&oldest);
                    }
                }
            }
        }
        old
    }

    /// Store-time read: `None` if absent or store-expired. An expired entry it
    /// lands on is dropped (cheap incremental cleanup).
    fn get_at<Q>(&mut self, now: Instant, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        match self.map.get(key) {
            Some(e) if is_expired(e, now) => {
                self.map.remove(key);
                None
            }
            Some(e) => Some(e.value.clone()),
            None => None,
        }
    }

    /// Read-time freshness: returns the value only if it was written within
    /// `max_age`. Ignores store-time expiry entirely and never mutates (the
    /// omni-nvr `get_fresh` contract: a stale frame just reads as absent).
    fn get_fresh_at<Q>(&self, now: Instant, key: &Q, max_age: Duration) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get(key).and_then(|e| {
            (now.saturating_duration_since(e.inserted) <= max_age).then(|| e.value.clone())
        })
    }

    /// Return the value ignoring every expiry, without mutating.
    fn peek<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get(key).map(|e| e.value.clone())
    }

    fn contains_at<Q>(&mut self, now: Instant, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        match self.map.get(key) {
            Some(e) if is_expired(e, now) => {
                self.map.remove(key);
                false
            }
            Some(_) => true,
            None => false,
        }
    }

    fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.remove(key).map(|e| e.value)
    }

    /// Drop every store-expired entry; returns how many were reclaimed. The leak
    /// fix: a never-re-read key is removed here without a per-access scan.
    fn prune_at(&mut self, now: Instant) -> usize {
        let before = self.map.len();
        self.map.retain(|_, e| !is_expired(e, now));
        before - self.map.len()
    }

    fn retain_entries<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &V) -> bool,
    {
        self.map.retain(|k, e| f(k, &e.value));
    }
}

// ---------------------------------------------------------------------------
// Sync TtlCache (feature `cache`, std-only).
// ---------------------------------------------------------------------------

/// A thread-safe in-memory TTL cache: `K -> V` with per-entry expiry, an
/// optional hard capacity, and explicit pruning.
///
/// Generic over the [`Clock`] `C` (defaulting to [`SystemClock`]); pass a
/// [`ManualClock`] via [`with_clock`](TtlCache::with_clock) for deterministic
/// tests. `K: Hash + Eq + Clone`, `V: Clone`.
///
/// Wrap in `Arc<TtlCache<..>>` to share one cache across tasks/handlers.
pub struct TtlCache<K, V, C = SystemClock> {
    store: Mutex<Store<K, V>>,
    clock: C,
}

impl<K: Hash + Eq + Clone, V: Clone> TtlCache<K, V, SystemClock> {
    /// A store-time cache: [`insert`](TtlCache::insert) expires entries after
    /// `default_ttl`. Unbounded — call [`prune_expired`](TtlCache::prune_expired)
    /// (or use [`with_capacity`](TtlCache::with_capacity)) to bound growth.
    #[must_use]
    pub fn new(default_ttl: Duration) -> Self {
        Self::build(Some(default_ttl), None, SystemClock)
    }

    /// A store-time cache with a hard `capacity`: once a new key pushes the map
    /// over `capacity`, expired entries are pruned and, if still over, the
    /// oldest-written entries are evicted.
    #[must_use]
    pub fn with_capacity(default_ttl: Duration, capacity: usize) -> Self {
        Self::build(Some(default_ttl), Some(capacity), SystemClock)
    }

    /// A read-time cache: entries never store-expire (so [`get`](TtlCache::get)
    /// always returns a present value), and freshness is decided per read via
    /// [`get_fresh`](TtlCache::get_fresh)`(k, max_age)`. The omni-nvr style.
    #[must_use]
    pub fn read_time() -> Self {
        Self::build(None, None, SystemClock)
    }

    /// [`read_time`](TtlCache::read_time) with a hard `capacity` bound.
    #[must_use]
    pub fn read_time_with_capacity(capacity: usize) -> Self {
        Self::build(None, Some(capacity), SystemClock)
    }
}

impl<K: Hash + Eq + Clone, V: Clone, C: Clock> TtlCache<K, V, C> {
    /// Fully-explicit constructor: `default_ttl` (`None` = read-time),
    /// `capacity` (`None` = unbounded), and an injected [`Clock`].
    #[must_use]
    pub fn with_clock(default_ttl: Option<Duration>, capacity: Option<usize>, clock: C) -> Self {
        Self::build(default_ttl, capacity, clock)
    }

    fn build(default_ttl: Option<Duration>, capacity: Option<usize>, clock: C) -> Self {
        Self {
            store: Mutex::new(Store::new(default_ttl, capacity)),
            clock,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store<K, V>> {
        self.store.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Insert using the construction-default TTL (or never-expiring for a
    /// read-time cache). Returns the previous value, if any.
    pub fn insert(&self, key: K, value: V) -> Option<V> {
        let now = self.clock.now();
        let mut s = self.lock();
        let ttl = s.default_ttl;
        s.insert_at(now, key, value, ttl)
    }

    /// Insert with an explicit per-write TTL, overriding the default. Returns the
    /// previous value, if any.
    pub fn insert_with_ttl(&self, key: K, value: V, ttl: Duration) -> Option<V> {
        let now = self.clock.now();
        self.lock().insert_at(now, key, value, Some(ttl))
    }

    /// Store-time read: `None` if absent or expired (an expired entry it touches
    /// is dropped). Accepts any borrowed key form (`cache.get("s")` on `String`
    /// keys).
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = self.clock.now();
        self.lock().get_at(now, key)
    }

    /// Read-time read: the value only if written within `max_age`. Ignores the
    /// store-time TTL and never mutates.
    pub fn get_fresh<Q>(&self, key: &Q, max_age: Duration) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = self.clock.now();
        self.lock().get_fresh_at(now, key, max_age)
    }

    /// The stored value ignoring every expiry, without mutating.
    pub fn peek<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.lock().peek(key)
    }

    /// Store-time presence (an expired entry it touches is dropped).
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = self.clock.now();
        self.lock().contains_at(now, key)
    }

    /// Remove and return the value for `key`, if present (ignores expiry).
    pub fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.lock().remove(key)
    }

    /// Drop every store-expired entry; returns how many were reclaimed. Call
    /// periodically (or after bursts) to bound growth — including keys that are
    /// written and never re-read.
    pub fn prune_expired(&self) -> usize {
        let now = self.clock.now();
        self.lock().prune_at(now)
    }

    /// Retain only the entries for which `f(&key, &value)` is `true` (e.g.
    /// w-maas `delete_by_target`'s value-predicate sweep). Ignores expiry.
    pub fn retain<F>(&self, f: F)
    where
        F: FnMut(&K, &V) -> bool,
    {
        self.lock().retain_entries(f);
    }

    /// Number of stored entries, **including** any expired-but-not-yet-pruned
    /// ones (matches `HashMap::len`; this is the value the capacity-trigger
    /// consumers compared against).
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// Whether the map holds zero entries (expired-but-unpruned still count).
    pub fn is_empty(&self) -> bool {
        self.lock().map.is_empty()
    }

    /// Remove all entries.
    pub fn clear(&self) {
        self.lock().map.clear();
    }

    /// The configured hard capacity, if any.
    #[must_use]
    pub fn capacity(&self) -> Option<usize> {
        self.lock().capacity
    }

    /// The construction-default TTL (`None` for a read-time cache).
    #[must_use]
    pub fn default_ttl(&self) -> Option<Duration> {
        self.lock().default_ttl
    }
}

// ---------------------------------------------------------------------------
// Async AsyncTtlCache (feature `cache-async`, pulls tokio["sync"]).
// ---------------------------------------------------------------------------

/// A `tokio::sync::Mutex`-backed [`TtlCache`] twin, for consumers that already
/// hold their cache behind an async mutex (w-radar `geoip`, legacy consumer `alerts`).
///
/// Note: the cache's critical section is pure memory and never spans an
/// `.await`, so the sync [`TtlCache`] is the better default even inside async
/// code. Reach for this only when you specifically want an async-mutex handle.
///
/// Available with feature `cache-async`.
#[cfg(feature = "cache-async")]
pub struct AsyncTtlCache<K, V, C = SystemClock> {
    store: tokio::sync::Mutex<Store<K, V>>,
    clock: C,
}

#[cfg(feature = "cache-async")]
impl<K: Hash + Eq + Clone, V: Clone> AsyncTtlCache<K, V, SystemClock> {
    /// Store-time cache with a construction-default TTL. See [`TtlCache::new`].
    #[must_use]
    pub fn new(default_ttl: Duration) -> Self {
        Self::build(Some(default_ttl), None, SystemClock)
    }

    /// Store-time cache with a hard capacity. See [`TtlCache::with_capacity`].
    #[must_use]
    pub fn with_capacity(default_ttl: Duration, capacity: usize) -> Self {
        Self::build(Some(default_ttl), Some(capacity), SystemClock)
    }

    /// Read-time cache. See [`TtlCache::read_time`].
    #[must_use]
    pub fn read_time() -> Self {
        Self::build(None, None, SystemClock)
    }

    /// Read-time cache with a hard capacity.
    #[must_use]
    pub fn read_time_with_capacity(capacity: usize) -> Self {
        Self::build(None, Some(capacity), SystemClock)
    }
}

#[cfg(feature = "cache-async")]
impl<K: Hash + Eq + Clone, V: Clone, C: Clock> AsyncTtlCache<K, V, C> {
    /// Fully-explicit constructor with an injected [`Clock`].
    #[must_use]
    pub fn with_clock(default_ttl: Option<Duration>, capacity: Option<usize>, clock: C) -> Self {
        Self::build(default_ttl, capacity, clock)
    }

    fn build(default_ttl: Option<Duration>, capacity: Option<usize>, clock: C) -> Self {
        Self {
            store: tokio::sync::Mutex::new(Store::new(default_ttl, capacity)),
            clock,
        }
    }

    /// Insert using the construction-default TTL. Returns the previous value.
    pub async fn insert(&self, key: K, value: V) -> Option<V> {
        let now = self.clock.now();
        let mut s = self.store.lock().await;
        let ttl = s.default_ttl;
        s.insert_at(now, key, value, ttl)
    }

    /// Insert with an explicit per-write TTL. Returns the previous value.
    pub async fn insert_with_ttl(&self, key: K, value: V, ttl: Duration) -> Option<V> {
        let now = self.clock.now();
        self.store.lock().await.insert_at(now, key, value, Some(ttl))
    }

    /// Store-time read: `None` if absent or expired.
    pub async fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = self.clock.now();
        self.store.lock().await.get_at(now, key)
    }

    /// Read-time read: the value only if written within `max_age`.
    pub async fn get_fresh<Q>(&self, key: &Q, max_age: Duration) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = self.clock.now();
        self.store.lock().await.get_fresh_at(now, key, max_age)
    }

    /// The stored value ignoring every expiry.
    pub async fn peek<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.store.lock().await.peek(key)
    }

    /// Store-time presence.
    pub async fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let now = self.clock.now();
        self.store.lock().await.contains_at(now, key)
    }

    /// Remove and return the value for `key`, if present.
    pub async fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.store.lock().await.remove(key)
    }

    /// Drop every store-expired entry; returns how many were reclaimed.
    pub async fn prune_expired(&self) -> usize {
        let now = self.clock.now();
        self.store.lock().await.prune_at(now)
    }

    /// Retain only entries for which `f(&key, &value)` is `true`.
    pub async fn retain<F>(&self, f: F)
    where
        F: FnMut(&K, &V) -> bool,
    {
        self.store.lock().await.retain_entries(f);
    }

    /// Number of stored entries (expired-but-unpruned included).
    pub async fn len(&self) -> usize {
        self.store.lock().await.map.len()
    }

    /// Whether the map holds zero entries.
    pub async fn is_empty(&self) -> bool {
        self.store.lock().await.map.is_empty()
    }

    /// Remove all entries.
    pub async fn clear(&self) {
        self.store.lock().await.map.clear();
    }
}

// ---------------------------------------------------------------------------
// Tests — deterministic via ManualClock, no sleeps, std-only.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Build a store-time cache on a hand-advanced clock; return (cache, clock).
    fn store_cache(ttl: Duration) -> (TtlCache<String, i32, ManualClock>, ManualClock) {
        let clock = ManualClock::new();
        let cache = TtlCache::with_clock(Some(ttl), None, clock.clone());
        (cache, clock)
    }

    #[test]
    fn store_ttl_expires_after_default_ttl() {
        let (cache, clock) = store_cache(secs(60));
        cache.insert("k".into(), 7);
        assert_eq!(cache.get("k"), Some(7)); // borrowed &str lookup on String key
        clock.advance(secs(59));
        assert_eq!(cache.get("k"), Some(7), "still fresh at 59s");
        clock.advance(secs(2));
        assert_eq!(cache.get("k"), None, "expired past 60s");
    }

    #[test]
    fn insert_with_ttl_overrides_the_default() {
        let (cache, clock) = store_cache(secs(3600));
        cache.insert_with_ttl("short".into(), 1, secs(10));
        cache.insert("long".into(), 2); // uses the 3600s default
        clock.advance(secs(11));
        assert_eq!(cache.get("short"), None, "per-insert 10s ttl expired");
        assert_eq!(cache.get("long"), Some(2), "default 3600s still fresh");
    }

    #[test]
    fn read_time_get_fresh_and_peek() {
        let clock = ManualClock::new();
        // read-time cache: entries never store-expire.
        let cache: TtlCache<i64, &str, ManualClock> =
            TtlCache::with_clock(None, None, clock.clone());
        cache.insert(1, "frame");
        assert_eq!(cache.get_fresh(&1, secs(5)), Some("frame"));
        // zero tolerance: not strictly newer-than-now rejects only when older.
        clock.advance(secs(6));
        assert_eq!(cache.get_fresh(&1, secs(5)), None, "older than 5s window");
        // store-time get never expires for a read-time cache; peek always sees it.
        assert_eq!(cache.get(&1), Some("frame"));
        assert_eq!(cache.peek(&1), Some("frame"));
    }

    #[test]
    fn capacity_evicts_oldest_written_entry() {
        let clock = ManualClock::new();
        let cache: TtlCache<i32, i32, ManualClock> =
            TtlCache::with_clock(Some(secs(3600)), Some(2), clock.clone());
        cache.insert(1, 10);
        cache.insert(2, 20);
        cache.insert(3, 30); // over capacity 2 → oldest (key 1) evicted
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&1), None, "oldest-written evicted");
        assert_eq!(cache.get(&2), Some(20));
        assert_eq!(cache.get(&3), Some(30));
    }

    #[test]
    fn capacity_prunes_expired_before_evicting_live() {
        let clock = ManualClock::new();
        let cache: TtlCache<i32, i32, ManualClock> =
            TtlCache::with_clock(Some(secs(10)), Some(2), clock.clone());
        cache.insert(1, 10);
        cache.insert(2, 20);
        clock.advance(secs(11)); // both 1 and 2 are now expired
        cache.insert(3, 30); // capacity hit → expired pruned first, live kept
        assert_eq!(cache.len(), 1, "expired 1+2 reclaimed, only 3 remains");
        assert_eq!(cache.get(&3), Some(30));
    }

    #[test]
    fn prune_expired_removes_only_expired_and_counts() {
        let (cache, clock) = store_cache(secs(30));
        cache.insert("a".into(), 1);
        clock.advance(secs(20));
        cache.insert("b".into(), 2); // b is 20s younger than a
        clock.advance(secs(15)); // a is 35s (expired), b is 15s (fresh)
        let removed = cache.prune_expired();
        assert_eq!(removed, 1, "only the expired entry counted");
        assert_eq!(cache.get("a"), None);
        assert_eq!(cache.get("b"), Some(2));
    }

    /// THE LEAK FIX: a key written once and never read again still lingers in
    /// the map after it expires (lazy get never visits it) — and is reclaimable
    /// via prune_expired without any per-access scan.
    #[test]
    fn never_reaccessed_expired_key_is_reclaimable_by_prune() {
        let (cache, clock) = store_cache(secs(60));
        cache.insert("orphan".into(), 99);
        clock.advance(secs(120)); // expired, but we deliberately never call get()
        assert_eq!(cache.len(), 1, "expired orphan still occupies a slot (the leak)");
        let removed = cache.prune_expired();
        assert_eq!(removed, 1, "prune reclaims the never-re-read key");
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn get_drops_the_expired_entry_it_touches() {
        let (cache, clock) = store_cache(secs(10));
        cache.insert("k".into(), 1);
        clock.advance(secs(11));
        assert_eq!(cache.len(), 1, "expired but not yet visited");
        assert_eq!(cache.get("k"), None);
        assert_eq!(cache.len(), 0, "get on an expired key reclaims it");
    }

    #[test]
    fn ttl_set_value_unit_models_a_cooldown_map() {
        // legacy consumer / scheduler cooldown shape: V = () keyed membership-with-expiry.
        let clock = ManualClock::new();
        let cooldown: TtlCache<String, (), ManualClock> =
            TtlCache::with_clock(Some(secs(300)), None, clock.clone());
        cooldown.insert("1.2.3.4".into(), ());
        assert!(cooldown.contains_key("1.2.3.4"));
        clock.advance(secs(301));
        assert!(!cooldown.contains_key("1.2.3.4"), "cooldown lapsed");
    }

    #[test]
    fn retain_supports_value_predicate_sweep() {
        // w-maas delete_by_target: drop entries whose value matches a target.
        let cache: TtlCache<String, String, SystemClock> = TtlCache::new(secs(3600));
        cache.insert("s1".into(), "dep-a".into());
        cache.insert("s2".into(), "dep-b".into());
        cache.retain(|_, target| target != "dep-a");
        assert_eq!(cache.get("s1"), None);
        assert_eq!(cache.get("s2"), Some("dep-b".into()));
    }

    #[test]
    fn insert_returns_previous_value_and_refreshes_recency() {
        let (cache, clock) = store_cache(secs(100));
        assert_eq!(cache.insert("k".into(), 1), None);
        clock.advance(secs(50));
        assert_eq!(cache.insert("k".into(), 2), Some(1), "returns old value");
        clock.advance(secs(60)); // 60s since the rewrite → still < 100s
        assert_eq!(cache.get("k"), Some(2), "rewrite reset the expiry clock");
    }

    #[test]
    fn remove_and_clear() {
        let cache: TtlCache<i32, i32> = TtlCache::new(secs(60));
        cache.insert(1, 1);
        cache.insert(2, 2);
        assert_eq!(cache.remove(&1), Some(1));
        assert_eq!(cache.remove(&1), None);
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn manual_clock_advances_monotonically() {
        let clock = ManualClock::new();
        let t0 = clock.now();
        clock.advance(secs(5));
        assert!(clock.now() >= t0 + secs(5));
    }

    #[cfg(feature = "cache-async")]
    #[tokio::test(flavor = "current_thread")]
    async fn async_cache_store_ttl_and_prune() {
        let clock = ManualClock::new();
        let cache: AsyncTtlCache<String, i32, ManualClock> =
            AsyncTtlCache::with_clock(Some(secs(60)), None, clock.clone());
        cache.insert("k".into(), 7).await;
        assert_eq!(cache.get("k").await, Some(7));
        clock.advance(secs(61));
        // never-re-read: lingers until pruned.
        assert_eq!(cache.len().await, 1);
        assert_eq!(cache.prune_expired().await, 1);
        assert_eq!(cache.get("k").await, None);
        assert!(cache.is_empty().await);
    }

    #[cfg(feature = "cache-async")]
    #[tokio::test(flavor = "current_thread")]
    async fn async_cache_read_time_get_fresh() {
        let clock = ManualClock::new();
        let cache: AsyncTtlCache<i64, &str, ManualClock> =
            AsyncTtlCache::with_clock(None, None, clock.clone());
        cache.insert(1, "frame").await;
        assert_eq!(cache.get_fresh(&1, secs(5)).await, Some("frame"));
        clock.advance(secs(6));
        assert_eq!(cache.get_fresh(&1, secs(5)).await, None);
        assert_eq!(cache.peek(&1).await, Some("frame"));
    }
}
