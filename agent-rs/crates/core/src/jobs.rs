//! Background passes (Python `every(seconds, delay, fn)`, `supervised(fn)` and one-shot threads in `serve()`).
//!
//! Each module exposes `pub fn jobs() -> Vec<Job>`; the agent binary starts them all with [`start`]. A run that
//! fails or panics is logged and the schedule goes on (Python printed `fn: Error: message` and slept).

use crate::error::ApiError;
use crate::state::AppState;
use futures::future::BoxFuture;
use std::sync::Arc;
use std::time::Duration;

/// When a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schedule {
    /// Python `every(every, delay, fn)`: wait `delay`, run, wait `every` after each run ends, forever.
    Every {
        /// Period between the end of a run and the next start.
        every: Duration,
        /// First wait.
        delay: Duration,
    },
    /// Once, after `delay` (Python one-shot threads at start).
    Once {
        /// Wait before the run.
        delay: Duration,
    },
    /// Python `supervise(fn, backoff=30)`: a long-running loop; when it fails it is restarted after `backoff`, when it
    /// returns `Ok` it is done.
    Supervised {
        /// Wait before a restart.
        backoff: Duration,
    },
}

/// The work of a job.
pub type JobFn = Arc<dyn Fn(AppState) -> BoxFuture<'static, Result<(), ApiError>> + Send + Sync>;

/// One background job.
#[derive(Clone)]
pub struct Job {
    /// Name for logs (the Python function name).
    pub name: &'static str,
    /// When it runs.
    pub schedule: Schedule,
    /// What it does.
    pub run: JobFn,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job").field("name", &self.name).field("schedule", &self.schedule).finish()
    }
}

impl Job {
    /// `every(secs, delay, run)`.
    pub fn every<F, Fut>(name: &'static str, every_secs: u64, delay_secs: u64, run: F) -> Self
    where
        F: Fn(AppState) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), ApiError>> + Send + 'static,
    {
        Self {
            name,
            schedule: Schedule::Every { every: Duration::from_secs(every_secs), delay: Duration::from_secs(delay_secs) },
            run: Arc::new(move |s| Box::pin(run(s))),
        }
    }

    /// Once after `delay_secs`.
    pub fn once<F, Fut>(name: &'static str, delay_secs: u64, run: F) -> Self
    where
        F: Fn(AppState) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), ApiError>> + Send + 'static,
    {
        Self { name, schedule: Schedule::Once { delay: Duration::from_secs(delay_secs) }, run: Arc::new(move |s| Box::pin(run(s))) }
    }

    /// A supervised loop restarted after `backoff_secs`.
    pub fn supervised<F, Fut>(name: &'static str, backoff_secs: u64, run: F) -> Self
    where
        F: Fn(AppState) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), ApiError>> + Send + 'static,
    {
        Self {
            name,
            schedule: Schedule::Supervised { backoff: Duration::from_secs(backoff_secs) },
            run: Arc::new(move |s| Box::pin(run(s))),
        }
    }

    /// Runs the job once now, catching panics (tests call this directly).
    pub async fn run_once(&self, state: &AppState) -> Result<(), ApiError> {
        match tokio::spawn((self.run)(state.clone())).await {
            Ok(r) => r,
            Err(e) => Err(ApiError::internal(format!("{} panicked: {e}", self.name))),
        }
    }
}

async fn sleep_or_stop(state: &AppState, d: Duration) -> bool {
    tokio::select! {
        () = tokio::time::sleep(d) => true,
        () = state.shutdown.cancelled() => false,
    }
}

/// Starts every job on the runtime; they stop when `state.shutdown` is cancelled.
pub fn start(state: &AppState, jobs: Vec<Job>) -> Vec<tokio::task::JoinHandle<()>> {
    jobs.into_iter()
        .map(|job| {
            let state = state.clone();
            tokio::spawn(async move {
                let log = |r: Result<(), ApiError>| {
                    if let Err(e) = r {
                        tracing::warn!(job = job.name, "{e}");
                    }
                };
                match job.schedule {
                    Schedule::Every { every, delay } => {
                        if !sleep_or_stop(&state, delay).await {
                            return;
                        }
                        loop {
                            log(job.run_once(&state).await);
                            if !sleep_or_stop(&state, every).await {
                                return;
                            }
                        }
                    }
                    Schedule::Once { delay } => {
                        if sleep_or_stop(&state, delay).await {
                            log(job.run_once(&state).await);
                        }
                    }
                    Schedule::Supervised { backoff } => loop {
                        // Python supervise(): a watcher that returns normally is done; one that fails restarts.
                        tokio::select! {
                            r = job.run_once(&state) => match r {
                                Ok(()) => return,
                                Err(e) => log(Err(e)),
                            },
                            () = state.shutdown.cancelled() => return,
                        }
                        if !sleep_or_stop(&state, backoff).await {
                            return;
                        }
                    },
                }
            })
        })
        .collect()
}
