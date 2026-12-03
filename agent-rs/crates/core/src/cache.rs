//! The read cache (Python `cached(key, ttl, fn)`), stale-while-revalidate:
//!
//! * missing key: compute now and store; errors reach the caller and nothing is stored. Concurrent first calls for
//!   the same key share one computation (single-flight; Python computed twice).
//! * fresh (younger than `ttl`): the stored value.
//! * stale: the stored value now, and ONE background refresh per key at a time; a failed refresh keeps the old
//!   value and the next call may try again.
//!
//! Keys are the Python keys (CONTRACT.md "Cache keys") because some code invalidates by key or prefix
//! (`proxy:`, `coolify:`). Entries older than one hour are dropped by housekeeping. Values are type-erased; a
//! lookup with another type than the one stored behaves as a miss.

use crate::clock::Clock;
use crate::error::ApiError;
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};

type Value = Arc<dyn Any + Send + Sync>;

#[derive(Default)]
struct Inner {
    entries: HashMap<String, (f64, Value)>,
    refreshing: HashSet<String>,
    filling: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
}

/// The shared cache.
pub struct Cache {
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache").finish_non_exhaustive()
    }
}

impl Cache {
    /// An empty cache on `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock, inner: Mutex::new(Inner::default()) }
    }

    fn lookup<T: Clone + Send + Sync + 'static>(&self, key: &str) -> Option<(f64, T)> {
        let inner = self.inner.lock().ok()?;
        let (at, v) = inner.entries.get(key)?;
        v.downcast_ref::<T>().map(|t| (*at, t.clone()))
    }

    /// The stored value, whatever its age.
    pub fn get<T: Clone + Send + Sync + 'static>(&self, key: &str) -> Option<T> {
        self.lookup(key).map(|(_, v)| v)
    }

    /// Stores a value as fresh now (Python `cache[key] = (time.time(), value)`).
    pub fn set<T: Send + Sync + 'static>(&self, key: &str, value: T) {
        self.set_at(key, value, self.clock.now());
    }

    /// Stores a value with an explicit timestamp (tests age entries this way).
    pub fn set_at<T: Send + Sync + 'static>(&self, key: &str, value: T, at: f64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.insert(key.to_owned(), (at, Arc::new(value)));
        }
    }

    /// Makes an entry look `seconds` older (tests).
    pub fn age(&self, key: &str, seconds: f64) {
        if let Ok(mut inner) = self.inner.lock()
            && let Some(e) = inner.entries.get_mut(key)
        {
            e.0 -= seconds;
        }
    }

    /// Drops one key (Python `cache.pop(key, None)`).
    pub fn pop(&self, key: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.remove(key);
        }
    }

    /// Drops every key starting with `prefix`.
    pub fn pop_prefix(&self, prefix: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.retain(|k, _| !k.starts_with(prefix));
        }
    }

    /// Drops entries stored more than `seconds` ago (housekeeping uses 3600).
    pub fn purge_older_than(&self, seconds: f64) {
        let now = self.clock.now();
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.retain(|_, (at, _)| now - *at <= seconds);
        }
    }

    /// True when the key is stored.
    pub fn contains(&self, key: &str) -> bool {
        self.inner.lock().map(|i| i.entries.contains_key(key)).unwrap_or(false)
    }

    /// True while a background refresh of `key` runs.
    pub fn is_refreshing(&self, key: &str) -> bool {
        self.inner.lock().map(|i| i.refreshing.contains(key)).unwrap_or(false)
    }

    /// Forgets everything.
    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.clear();
        }
    }

    /// Python `cached(key, ttl, fn)`. `make` builds the computation; it runs at most once per call.
    pub async fn cached<T, F, Fut>(self: &Arc<Self>, key: &str, ttl_secs: f64, make: F) -> Result<T, ApiError>
    where
        T: Clone + Send + Sync + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ApiError>> + Send + 'static,
    {
        if let Some((at, value)) = self.lookup::<T>(key) {
            if self.clock.now() - at >= ttl_secs {
                self.refresh_in_background(key, make);
            }
            return Ok(value);
        }
        let gate = {
            let mut inner = self.inner.lock().map_err(|_| ApiError::internal("cache lock poisoned"))?;
            Arc::clone(inner.filling.entry(key.to_owned()).or_default())
        };
        let _guard = gate.lock().await;
        if let Some((_, value)) = self.lookup::<T>(key) {
            return Ok(value);
        }
        let result = make().await;
        if let Ok(value) = &result {
            self.set(key, value.clone());
        }
        if let Ok(mut inner) = self.inner.lock() {
            inner.filling.remove(key);
        }
        result
    }

    fn refresh_in_background<T, F, Fut>(self: &Arc<Self>, key: &str, make: F)
    where
        T: Clone + Send + Sync + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ApiError>> + Send + 'static,
    {
        let start = match self.inner.lock() {
            Ok(mut inner) => inner.refreshing.insert(key.to_owned()),
            Err(_) => false,
        };
        if !start {
            return;
        }
        let cache = Arc::clone(self);
        let key = key.to_owned();
        tokio::spawn(async move {
            // A panic in the refresh must not leave the key marked as refreshing forever.
            let job = tokio::spawn(make());
            match job.await {
                Ok(Ok(value)) => cache.set(&key, value),
                Ok(Err(e)) => tracing::warn!("refresh {key}: {e}"),
                Err(e) => tracing::warn!("refresh {key}: {e}"),
            }
            if let Ok(mut inner) = cache.inner.lock() {
                inner.refreshing.remove(&key);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn cache() -> (Arc<Cache>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(1000.0));
        (Arc::new(Cache::new(clock.clone())), clock)
    }

    async fn wait_idle(c: &Cache, key: &str) {
        for _ in 0..500 {
            if !c.is_refreshing(key) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn first_call_computes_then_serves_stale_while_refreshing_once() {
        let (c, clock) = cache();
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let make = |calls: Arc<AtomicUsize>, gate: Arc<tokio::sync::Notify>| {
            move || async move {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                if n > 1 {
                    gate.notified().await;
                }
                Ok::<usize, ApiError>(n)
            }
        };
        assert_eq!(c.cached("k", 10.0, make(calls.clone(), gate.clone())).await.unwrap(), 1);
        assert_eq!(c.cached("k", 10.0, make(calls.clone(), gate.clone())).await.unwrap(), 1, "fresh: no call");
        clock.advance(11.0);
        assert_eq!(c.cached("k", 10.0, make(calls.clone(), gate.clone())).await.unwrap(), 1, "stale: old value now");
        assert_eq!(c.cached("k", 10.0, make(calls.clone(), gate.clone())).await.unwrap(), 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.notify_waiters();
        wait_idle(&c, "k").await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one refresh at a time");
        assert_eq!(c.get::<usize>("k"), Some(2));
    }

    #[tokio::test]
    async fn failed_refresh_keeps_the_old_value() {
        let (c, clock) = cache();
        c.set("k", "old".to_owned());
        clock.advance(100.0);
        let v = c.cached("k", 10.0, || async { Err::<String, _>(ApiError::internal("boom")) }).await.unwrap();
        assert_eq!(v, "old");
        wait_idle(&c, "k").await;
        assert_eq!(c.get::<String>("k").as_deref(), Some("old"));
        assert!(!c.is_refreshing("k"), "the next call may try again");
    }

    #[tokio::test]
    async fn first_call_errors_reach_the_caller() {
        let (c, _) = cache();
        let r = c.cached("k2", 10.0, || async { Err::<u8, _>(ApiError::bad("no")) }).await;
        assert!(matches!(r, Err(ApiError::BadRequest(m)) if m == "no"));
        assert!(!c.contains("k2"));
    }

    #[tokio::test]
    async fn concurrent_first_calls_compute_once() {
        let (c, _) = cache();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let c = c.clone();
            let calls = calls.clone();
            tasks.push(tokio::spawn(async move {
                c.cached("k", 10.0, move || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok::<u32, ApiError>(7)
                })
                .await
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap(), 7);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn invalidation_and_housekeeping() {
        let (c, clock) = cache();
        c.set("proxy:a:", 1u8);
        c.set("proxy:b:", 2u8);
        c.set("coolify:x:", 3u8);
        c.pop_prefix("proxy:");
        assert!(!c.contains("proxy:a:") && c.contains("coolify:x:"));
        c.set_at("stale", 1u8, clock.now() - 7200.0);
        c.purge_older_than(3600.0);
        assert!(!c.contains("stale") && c.contains("coolify:x:"));
        c.pop("coolify:x:");
        assert!(!c.contains("coolify:x:"));
        assert_eq!(c.get::<String>("nope"), None);
        c.set("typed", 5u8);
        assert_eq!(c.get::<u16>("typed"), None, "another type is a miss");
    }
}
