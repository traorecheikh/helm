//! The maint module's in-memory state (Python globals `updates_running`, `audit_lock`, `audit_state`, the `lock`
//! around `reboot.json` / `autofix.json`) and its seams: the platform APIs, sleeping, the recent-visitor count, the
//! uptime monitor's last pass and the automatic fix. Production uses [`Seams::default`]; tests install scripted ones
//! with [`set_seams`] (the Python suite patched `dokploy`, `coolify`, `time.sleep`, `real_recent`, `http_status`,
//! `autofix_one`...).

use bytes::Bytes;
use futures::future::BoxFuture;
use helm_core::clients::Passthrough;
use helm_core::prelude::*;
use http::Method;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// The platform calls maint makes (Python `dokploy()`, `coolify()`, `projects_with_app_names()`, `http_status()`).
pub trait Platform: Send + Sync + 'static {
    /// Python `dokploy(method, procedure, query, body)`.
    fn dokploy<'a>(
        &'a self,
        s: &'a AppState,
        method: Method,
        procedure: &'a str,
        query: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Passthrough>;
    /// Python `coolify(method, path, query, body)`.
    fn coolify<'a>(&'a self, s: &'a AppState, method: Method, path: &'a str, query: &'a str, body: Bytes) -> BoxFuture<'a, Passthrough>;
    /// Python `cached("proxy:project.all:", 10, projects_with_app_names)`.
    fn projects<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, Passthrough>;
    /// Python `http_status(host)`: the status of `GET https://<host>/` (15 s), 0 when nothing answered.
    fn http_status<'a>(&'a self, s: &'a AppState, host: &'a str) -> BoxFuture<'a, u16>;
}

/// The real platforms (core HTTP clients, proxy's project listing).
#[derive(Debug, Default, Clone, Copy)]
pub struct RealPlatform;

impl Platform for RealPlatform {
    fn dokploy<'a>(
        &'a self,
        s: &'a AppState,
        method: Method,
        procedure: &'a str,
        query: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Passthrough> {
        Box::pin(async move { helm_core::clients::dokploy(s, &method, procedure, query, body).await })
    }

    fn coolify<'a>(&'a self, s: &'a AppState, method: Method, path: &'a str, query: &'a str, body: Bytes) -> BoxFuture<'a, Passthrough> {
        Box::pin(async move { helm_core::clients::coolify(s, &method, path, query, body).await })
    }

    fn projects<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, Passthrough> {
        Box::pin(helm_proxy::projects_with_app_names(s))
    }

    fn http_status<'a>(&'a self, s: &'a AppState, host: &'a str) -> BoxFuture<'a, u16> {
        Box::pin(async move {
            match s
                .http
                .get(format!("https://{host}/"))
                .header(http::header::USER_AGENT, "helm-agent")
                .timeout(Duration::from_secs(15))
                .send()
                .await
            {
                Ok(r) => r.status().as_u16(),
                Err(_) => 0,
            }
        })
    }
}

/// `time.sleep(seconds)`.
pub type SleepFn = Arc<dyn Fn(AppState, f64) -> BoxFuture<'static, ()> + Send + Sync>;
/// `real_recent()`: real visitors in the last 15 minutes.
pub type CountFn = Arc<dyn Fn(AppState) -> BoxFuture<'static, ApiResult<i64>> + Send + Sync>;
/// `monitor_pass[0]`: start time of the uptime monitor's last complete pass.
pub type MonitorFn = Arc<dyn Fn(&AppState) -> f64 + Send + Sync>;
/// Replaces `autofix_one(key, svc, critical, now)` (tests record the calls instead of redeploying).
pub type AutofixHook = Arc<dyn Fn(String, crate::dto::ServiceRef, Vec<String>, f64) + Send + Sync>;

/// The swappable parts.
#[derive(Clone)]
pub struct Seams {
    /// Platform APIs.
    pub platform: Arc<dyn Platform>,
    /// Sleeping (tests advance a manual clock instead).
    pub sleep: SleepFn,
    /// Recent real visitors.
    pub real_recent: CountFn,
    /// Last uptime pass start.
    pub monitor_pass: MonitorFn,
    /// When set, called instead of the real `autofix_one`.
    pub autofix_one: Option<AutofixHook>,
}

impl std::fmt::Debug for Seams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seams").finish_non_exhaustive()
    }
}

/// Real sleep; after SIGTERM it never returns, so a long wait loop stops with the runtime instead of spinning.
async fn real_sleep(s: AppState, seconds: f64) {
    let d = Duration::from_secs_f64(if seconds.is_finite() { seconds.clamp(0.0, 86_400.0) } else { 0.0 });
    tokio::select! {
        () = tokio::time::sleep(d) => {}
        () = s.shutdown.cancelled() => futures::future::pending::<()>().await,
    }
}

impl Default for Seams {
    fn default() -> Self {
        Self {
            platform: Arc::new(RealPlatform),
            sleep: Arc::new(|s, secs| Box::pin(real_sleep(s, secs))),
            real_recent: Arc::new(|s| Box::pin(async move { crate::visitors::real_recent(&s, 15).await })),
            monitor_pass: Arc::new(monitor_start),
            autofix_one: None,
        }
    }
}

/// In-memory state of the module (one per `AppState`).
#[derive(Default)]
pub(crate) struct MaintState {
    seams: RwLock<Option<Seams>>,
    /// Python `updates_running`.
    pub updates_running: AtomicBool,
    /// Python `audit_lock`: one Trivy scan at a time.
    pub audit_lock: Arc<tokio::sync::Mutex<()>>,
    /// Python `audit_state["manualAt"]`.
    pub manual_at: Mutex<f64>,
    /// Python `lock` around the read-modify-write of `reboot.json` and `autofix.json`.
    pub files: Arc<Mutex<()>>,
    /// Python `monitor_pass` (started, finished), when the uptime monitor reports it here.
    pub monitor: Mutex<(f64, f64)>,
    /// Where the uptime monitor's pass is read from (the agent wires `helm_watch::monitor_pass`).
    monitor_source: RwLock<Option<MonitorFn>>,
}

/// The start of the uptime monitor's last complete pass: from the registered source, else from
/// [`record_monitor_pass`].
fn monitor_start(state: &AppState) -> f64 {
    let m = state.module::<MaintState>();
    let source = m.monitor_source.read().ok().and_then(|s| s.clone());
    match source {
        Some(f) => f(state),
        None => m.monitor.lock().map(|p| p.0).unwrap_or(0.0),
    }
}

/// Registers where the uptime monitor's last pass is read. The agent wires it at start:
/// `helm_maint::set_monitor_source(&state, Arc::new(|s| helm_watch::monitor_pass(s).0))` (maint may not depend on
/// watch directly).
pub fn set_monitor_source(state: &AppState, source: MonitorFn) {
    if let Ok(mut s) = state.module::<MaintState>().monitor_source.write() {
        *s = Some(source);
    }
}

/// Installs the seams of this `AppState` (tests).
pub fn set_seams(state: &AppState, seams: Seams) {
    if let Ok(mut s) = state.module::<MaintState>().seams.write() {
        *s = Some(seams);
    }
}

/// The seams in use.
pub(crate) fn seams(state: &AppState) -> Seams {
    state.module::<MaintState>().seams.read().ok().and_then(|s| s.clone()).unwrap_or_default()
}

/// Records the uptime monitor's last complete pass (Python `monitor_pass = (started, finished)`).
pub fn record_monitor_pass(state: &AppState, started: f64, finished: f64) {
    if let Ok(mut m) = state.module::<MaintState>().monitor.lock() {
        *m = (started, finished);
    }
}

/// `time.sleep(seconds)` through the seams.
pub(crate) async fn sleep(state: &AppState, seconds: f64) {
    let f = seams(state).sleep;
    f(state.clone(), seconds).await;
}

/// `dokploy(...)` through the seams.
pub(crate) async fn dokploy(state: &AppState, method: Method, procedure: &str, query: &str, body: Bytes) -> Passthrough {
    let p = seams(state).platform;
    p.dokploy(state, method, procedure, query, body).await
}

/// `coolify(...)` through the seams.
pub(crate) async fn coolify(state: &AppState, method: Method, path: &str, query: &str, body: Bytes) -> Passthrough {
    let p = seams(state).platform;
    p.coolify(state, method, path, query, body).await
}

/// `cached("proxy:project.all:", 10, projects_with_app_names)` through the seams.
pub(crate) async fn projects(state: &AppState) -> Passthrough {
    let p = seams(state).platform;
    p.projects(state).await
}

/// `http_status(host)` through the seams.
pub(crate) async fn http_status(state: &AppState, host: &str) -> u16 {
    let p = seams(state).platform;
    p.http_status(state, host).await
}

/// `real_recent()` through the seams.
pub(crate) async fn real_recent(state: &AppState) -> ApiResult<i64> {
    let f = seams(state).real_recent;
    f(state.clone()).await
}
