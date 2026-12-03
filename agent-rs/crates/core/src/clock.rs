//! Wall clock behind a trait so tests can move time (the Python suite patches `time.time`).
//! Every piece of logic that compares against "now" must use `state.clock`, never `SystemTime` directly.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix time source.
pub trait Clock: Send + Sync + 'static {
    /// Seconds since the Unix epoch, with a fraction (Python `time.time()`).
    fn now(&self) -> f64;

    /// Whole seconds since the epoch (Python `int(time.time())`).
    fn unix(&self) -> i64 {
        self.now().floor() as i64
    }
}

/// The real clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> f64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    }
}

/// A clock tests set and move by hand. Microsecond resolution.
#[derive(Debug)]
pub struct ManualClock {
    micros: AtomicI64,
}

impl ManualClock {
    /// Starts at `now` (seconds).
    pub fn new(now: f64) -> Self {
        Self { micros: AtomicI64::new((now * 1e6) as i64) }
    }

    /// Starts at the real current time.
    pub fn at_system_time() -> Self {
        Self::new(SystemClock.now())
    }

    /// Jumps to `now` (seconds).
    pub fn set(&self, now: f64) {
        self.micros.store((now * 1e6) as i64, Ordering::SeqCst);
    }

    /// Moves forward (or back, with a negative value).
    pub fn advance(&self, seconds: f64) {
        self.micros.fetch_add((seconds * 1e6) as i64, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> f64 {
        self.micros.load(Ordering::SeqCst) as f64 / 1e6
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_moves() {
        let c = ManualClock::new(1000.0);
        assert_eq!(c.unix(), 1000);
        c.advance(20.5);
        assert!((c.now() - 1020.5).abs() < 1e-6);
        c.set(5.0);
        assert_eq!(c.unix(), 5);
        assert!(SystemClock.unix() > 1_700_000_000);
    }
}
