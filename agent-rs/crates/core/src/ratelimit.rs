//! Keyed token buckets with the exact Python `rate_ok` semantics: a bucket starts full with `per_minute` tokens,
//! refills continuously at `per_minute / 60` tokens per second, never above `per_minute`; a request takes one token.
//! The table is bounded at [`MAX_BUCKETS`] keys: when full, buckets idle for more than 120 s go first (they would
//! start full anyway), then the oldest half by last use.
//!
//! Keys and budgets used by the agent (CONTRACT.md "Rate limits"):
//! `ip:<client ip>` 600/min, `dev:<device id>` 300/min, `authfail:<ip>` 20/min (audit of failed signatures),
//! `pairstatus:<ip>` 40/min, `pair:<ip>` 6/min, `pair:all` 3/min (POST pairing, all addresses together).
//!
//! Not `governor`: the contract needs Python's exact refill, eviction order and test hooks to drain a bucket.

use crate::clock::Clock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Python `MAX_BUCKETS`.
pub const MAX_BUCKETS: usize = 10_000;

/// Per-address budget.
pub const IP_PER_MINUTE: f64 = 600.0;
/// Per-device budget.
pub const DEVICE_PER_MINUTE: f64 = 300.0;
/// Failed-signature audit budget per address.
pub const AUTHFAIL_PER_MINUTE: f64 = 20.0;
/// `/pair/status` polls per address.
pub const PAIR_STATUS_PER_MINUTE: f64 = 40.0;
/// Other `/pair/*` calls per address.
pub const PAIR_PER_MINUTE: f64 = 6.0;
/// POST `/pair/*` from all addresses together.
pub const PAIR_ALL_PER_MINUTE: f64 = 3.0;

/// The bucket table.
pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    max: usize,
    buckets: Mutex<HashMap<String, (f64, f64)>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter").field("max", &self.max).finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// A table of at most [`MAX_BUCKETS`] keys.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_capacity(clock, MAX_BUCKETS)
    }

    /// A table of at most `max` keys (tests).
    pub fn with_capacity(clock: Arc<dyn Clock>, max: usize) -> Self {
        Self { clock, max: max.max(2), buckets: Mutex::new(HashMap::new()) }
    }

    /// Python `rate_ok(key, per_minute)`: true and one token taken, or false.
    pub fn check(&self, key: &str, per_minute: f64) -> bool {
        let now = self.clock.now();
        let Ok(mut b) = self.buckets.lock() else { return true };
        if b.len() >= self.max && !b.contains_key(key) {
            b.retain(|_, (_, at)| now - *at <= 120.0);
            if b.len() >= self.max {
                let mut by_age: Vec<(String, f64)> = b.iter().map(|(k, (_, at))| (k.clone(), *at)).collect();
                by_age.sort_by(|x, y| x.1.total_cmp(&y.1));
                for (k, _) in by_age.into_iter().take(self.max / 2) {
                    b.remove(&k);
                }
            }
        }
        let (tokens, last) = b.get(key).copied().unwrap_or((per_minute, now));
        let tokens = per_minute.min(tokens + (now - last) * per_minute / 60.0);
        if tokens < 1.0 {
            b.insert(key.to_owned(), (tokens, now));
            return false;
        }
        b.insert(key.to_owned(), (tokens - 1.0, now));
        true
    }

    /// Sets a bucket (tests: `drain("ip:127.0.0.1")` is Python's `buckets[key] = (0.0, time.time())`).
    pub fn set(&self, key: &str, tokens: f64, at: f64) {
        if let Ok(mut b) = self.buckets.lock() {
            b.insert(key.to_owned(), (tokens, at));
        }
    }

    /// Empties a bucket now.
    pub fn drain(&self, key: &str) {
        self.set(key, 0.0, self.clock.now());
    }

    /// Forgets every bucket.
    pub fn clear(&self) {
        if let Ok(mut b) = self.buckets.lock() {
            b.clear();
        }
    }

    /// Number of keys held.
    pub fn len(&self) -> usize {
        self.buckets.lock().map(|b| b.len()).unwrap_or(0)
    }

    /// True when no key is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The keys held (tests).
    pub fn keys(&self) -> Vec<String> {
        self.buckets.lock().map(|b| b.keys().cloned().collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn bucket_refills_over_time() {
        let clock = Arc::new(ManualClock::new(1000.0));
        let r = RateLimiter::new(clock.clone());
        assert_eq!((0..4).map(|_| r.check("k", 3.0)).collect::<Vec<_>>(), [true, true, true, false]);
        clock.advance(20.0);
        assert!(r.check("k", 3.0));
        assert!(!r.check("k", 3.0));
        clock.advance(3600.0);
        assert_eq!((0..4).map(|_| r.check("k", 3.0)).collect::<Vec<_>>(), [true, true, true, false], "never more than the burst");
    }

    #[test]
    fn buckets_stay_bounded_and_new_keys_are_never_refused() {
        let clock = Arc::new(ManualClock::new(1000.0));
        let r = RateLimiter::with_capacity(clock, 50);
        for i in 0..200 {
            assert!(r.check(&format!("ip:{i}"), 10.0));
        }
        assert!(r.len() <= 50);
        assert!(r.check("ip:new", 10.0));
    }

    #[test]
    fn idle_buckets_go_first() {
        let clock = Arc::new(ManualClock::new(1000.0));
        let r = RateLimiter::with_capacity(clock, 4);
        r.set("idle1", 3.0, 800.0);
        r.set("idle2", 3.0, 800.0);
        r.set("busy1", 1.0, 1000.0);
        r.set("busy2", 1.0, 1000.0);
        assert!(r.check("new", 3.0));
        let mut keys = r.keys();
        keys.sort();
        assert_eq!(keys, ["busy1", "busy2", "new"]);
    }

    #[test]
    fn oldest_half_goes_when_all_are_busy() {
        let clock = Arc::new(ManualClock::new(1000.0));
        let r = RateLimiter::with_capacity(clock, 4);
        for i in 0..4 {
            r.set(&format!("b{i}"), 1.0, 990.0 + f64::from(i));
        }
        assert!(r.check("new", 3.0));
        let mut keys = r.keys();
        keys.sort();
        assert_eq!(keys, ["b2", "b3", "new"]);
    }

    #[test]
    fn drained_bucket_refuses() {
        let r = RateLimiter::new(Arc::new(ManualClock::new(10.0)));
        r.drain("ip:x");
        assert!(!r.check("ip:x", 600.0));
        r.clear();
        assert!(r.check("ip:x", 600.0));
        assert!(!r.is_empty());
    }
}
