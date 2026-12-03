//! In-memory state of the ops module (Python globals `cpu_percent`, `net_rate`, `mem_history`, `disk_history`,
//! `clean_lock`, `watch_state`), one instance per `AppState` (`state.module::<OpsState>()`).

use crate::dto::{DiskPoint, MemPoint};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Python `mem_history` maxlen (24 h of 15 min points).
pub const MEM_POINTS: usize = 96;
/// Python `disk_history` maxlen (30 days of hourly points).
pub const DISK_POINTS: usize = 720;

/// Host numbers measured by the sampler.
#[derive(Debug, Default, Clone)]
pub struct Samples {
    /// Python `cpu_percent`.
    pub cpu_percent: f64,
    /// Python `net_rate["rx"]`.
    pub net_rx: f64,
    /// Python `net_rate["tx"]`.
    pub net_tx: f64,
    /// Python `mem_history`.
    pub mem_history: VecDeque<MemPoint>,
    /// Python `disk_history`.
    pub disk_history: VecDeque<DiskPoint>,
}

impl Samples {
    /// `mem_history.append(p)` with the deque bound.
    pub fn push_mem(&mut self, p: MemPoint) {
        if self.mem_history.len() >= MEM_POINTS {
            self.mem_history.pop_front();
        }
        self.mem_history.push_back(p);
    }

    /// `disk_history.append(p)` with the deque bound.
    pub fn push_disk(&mut self, p: DiskPoint) {
        if self.disk_history.len() >= DISK_POINTS {
            self.disk_history.pop_front();
        }
        self.disk_history.push_back(p);
    }
}

/// The module state.
#[derive(Debug, Default)]
pub struct OpsState {
    /// Sampler output.
    pub samples: Mutex<Samples>,
    /// Python `clean_lock`: one Docker cleanup at a time.
    pub clean_lock: tokio::sync::Mutex<()>,
    /// Python `watch_state["docker_started"]`.
    pub docker_started: Mutex<Option<String>>,
    /// SSE keepalive period in milliseconds (0: the Python 25 s). Tests shorten it.
    keepalive_ms: AtomicU64,
    /// Sampler period in milliseconds (0: the Python 5 s). Tests shorten it.
    sample_ms: AtomicU64,
}

impl OpsState {
    /// Seconds without an event before `: keepalive`.
    pub fn keepalive(&self) -> Duration {
        match self.keepalive_ms.load(Ordering::Relaxed) {
            0 => Duration::from_secs(helm_core::sse::KEEPALIVE_SECS),
            ms => Duration::from_millis(ms),
        }
    }

    /// Changes the keepalive period (tests).
    pub fn set_keepalive(&self, d: Duration) {
        self.keepalive_ms.store(u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1), Ordering::Relaxed);
    }

    /// The sampler period (5 s).
    pub fn sample_period(&self) -> Duration {
        match self.sample_ms.load(Ordering::Relaxed) {
            0 => Duration::from_secs(5),
            ms => Duration::from_millis(ms),
        }
    }

    /// Changes the sampler period (tests). Rates are still computed per 5 s, like Python.
    pub fn set_sample_period(&self, d: Duration) {
        self.sample_ms.store(u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1), Ordering::Relaxed);
    }
}
