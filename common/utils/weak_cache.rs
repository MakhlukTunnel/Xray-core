//! Port of `common/utils/weak_cache.go` (Xray-core): a map holding weak
//! references to values, for shared expensive objects with automatic
//! cleanup when they are no longer used.
//!
//! Go relies on `weak.Pointer` plus `runtime.AddCleanup` to delete an
//! entry when its value is collected. Rust has no drop callback on
//! `Arc`, so dead entries are pruned lazily: `load` removes the entry it
//! finds dead, and `range` skips dead values. The observable contract is
//! the same — a value is only returned while some other owner keeps it
//! alive, and the cache itself never extends a value's lifetime — but a
//! dead entry can occupy the map until its key is next loaded or the
//! entry is overwritten, where Go would have removed it at collection
//! time.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex, Weak},
};

/// A map that holds weak references to values. Use for shared expensive
/// objects and automatic cleanup when no longer used. No background
/// thread is used for cleanup.
pub struct WeakCacheMap<K, V> {
    inner: Mutex<HashMap<K, Weak<V>>>,
    stores: std::sync::atomic::AtomicUsize,
}

impl<K, V> WeakCacheMap<K, V>
where
    K: Eq + Hash,
{
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            stores: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<K, Weak<V>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the cached value for `key` while it is still alive
    /// elsewhere, mirroring Go's `Load` returning `(value, true)`.
    pub fn load(&self, key: &K) -> Option<Arc<V>> {
        let mut map = self.lock();
        match map.get(key).and_then(Weak::upgrade) {
            Some(value) => Some(value),
            None => {
                // The entry is missing or its value is gone; drop the
                // dead entry the way Go's cleanup callback would have.
                map.remove(key);
                None
            }
        }
    }

    /// Stores a weak reference to `value` under `key`, replacing any
    /// previous entry. The cache does not keep `value` alive.
    pub fn store(&self, key: K, value: &Arc<V>) {
        let mut map = self.lock();
        map.insert(key, Arc::downgrade(value));
        // Periodic prune so dead entries cannot accumulate when
        // keys are never loaded again (Go removes at collection).
        let stores = self
            .stores
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if stores.is_multiple_of(256) && map.len() > 1024 {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
    }

    /// Calls `f` for each live entry until it returns `false`, mirroring
    /// Go's `Range`: the map is snapshotted under the lock first, then
    /// iterated without holding it, skipping values that have died.
    /// Iteration order is unspecified, as in Go.
    pub fn range(&self, mut f: impl FnMut(&K, Arc<V>) -> bool)
    where
        K: Clone,
    {
        let snapshot: Vec<(K, Weak<V>)> = {
            let map = self.lock();
            map.iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        };
        for (key, weak) in &snapshot {
            if let Some(value) = weak.upgrade()
                && !f(key, value)
            {
                break;
            }
        }
    }
}

impl<K, V> Default for WeakCacheMap<K, V>
where
    K: Eq + Hash,
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_store_and_death() {
        let cache = WeakCacheMap::<String, u32>::new();
        assert!(cache.load(&"missing".to_string()).is_none());

        let value = Arc::new(42);
        cache.store("answer".to_string(), &value);
        let loaded = cache.load(&"answer".to_string()).expect("live value");
        assert!(Arc::ptr_eq(&loaded, &value));
        drop(loaded);

        // The cache alone does not keep the value alive.
        drop(value);
        assert!(cache.load(&"answer".to_string()).is_none());
        // The dead entry was pruned by the failed load.
        assert!(cache.lock().is_empty());
    }

    #[test]
    fn store_replaces_without_clobbering() {
        let cache = WeakCacheMap::<&str, u32>::new();
        let first = Arc::new(1);
        let second = Arc::new(2);
        cache.store("key", &first);
        cache.store("key", &second);
        // The replaced value dying must not remove the newer entry (Go
        // guards its cleanup with the stored weak pointer identity).
        drop(first);
        let loaded = cache.load(&"key").expect("second value");
        assert_eq!(*loaded, 2);
        assert!(Arc::ptr_eq(&loaded, &second));
    }

    #[test]
    fn range_skips_dead_and_stops_on_false() {
        let cache = WeakCacheMap::<u32, u32>::new();
        let values: Vec<Arc<u32>> = (0..4).map(|i| Arc::new(i * 10)).collect();
        for (i, value) in values.iter().enumerate() {
            cache.store(i as u32, value);
        }
        // Kill one entry; range must skip it.
        let values: Vec<Option<Arc<u32>>> = values
            .into_iter()
            .enumerate()
            .map(|(i, v)| if i == 2 { None } else { Some(v) })
            .collect();

        let mut seen = Vec::new();
        cache.range(|key, value| {
            seen.push((*key, *value));
            true
        });
        seen.sort_unstable();
        assert_eq!(seen, vec![(0, 0), (1, 10), (3, 30)]);

        // Returning false stops the iteration immediately.
        let mut count = 0;
        cache.range(|_, _| {
            count += 1;
            false
        });
        assert_eq!(count, 1);
        drop(values);
    }

    #[test]
    fn range_does_not_hold_the_lock() {
        // Go snapshots before iterating, so the callback may use the
        // cache itself; a held Mutex would deadlock here.
        let cache = WeakCacheMap::<&str, u32>::new();
        let value = Arc::new(7);
        cache.store("key", &value);
        let mut reentered = false;
        cache.range(|key, _| {
            reentered = cache.load(key).is_some();
            true
        });
        assert!(reentered);
    }
}
