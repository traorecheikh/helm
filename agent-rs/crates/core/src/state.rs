//! `AppState`: everything a handler or a background job can reach. Cheap to clone (every field is an `Arc`).
//!
//! Module crates keep their own in-memory state (Python module globals such as `panic_until`, `scan_state`) in a
//! `Default` type of their own, reached with [`AppState::module`]: one instance per `AppState`, created on first use.
//! This keeps tests isolated (each test builds its own `AppState`) without any global.

use crate::cache::Cache;
use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::db::Db;
use crate::error::ApiError;
use crate::events::{Event, Events, OutboxConfig};
use crate::geo::GeoDb;
use crate::ratelimit::RateLimiter;
use crate::runner::{Runner, SystemRunner};
use futures::future::BoxFuture;
use serde_json::{Map, Value};
use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Python `CLOCK_SKEW`: signed requests older or newer than this many seconds are refused.
pub const CLOCK_SKEW: i64 = 60;
/// Python `slots = BoundedSemaphore(64)`: requests served at once; the next one gets a bare 503.
pub const MAX_SLOTS: usize = 64;

/// Nonces of accepted signed requests, kept `2 * CLOCK_SKEW` seconds (Python `nonces`).
#[derive(Debug, Default)]
pub struct Nonces {
    seen: Mutex<HashMap<String, f64>>,
}

impl Nonces {
    /// Purges expired nonces, then records `nonce` until `now + 2 * CLOCK_SKEW`. False when it was already seen.
    pub fn use_once(&self, nonce: &str, now: f64) -> bool {
        let Ok(mut seen) = self.seen.lock() else { return false };
        seen.retain(|_, exp| *exp >= now);
        if seen.contains_key(nonce) {
            return false;
        }
        // Bounded by the per-device rate limit (300/min/device) times the 120 s lifetime.
        seen.insert(nonce.to_owned(), now + 2.0 * CLOCK_SKEW as f64);
        true
    }

    /// Drops expired nonces (housekeeping).
    pub fn purge(&self, now: f64) {
        if let Ok(mut seen) = self.seen.lock() {
            seen.retain(|_, exp| *exp >= now);
        }
    }

    /// Number held (tests).
    pub fn len(&self) -> usize {
        self.seen.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// True when none is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Addresses discovered on the host by the agent firewall pass (Python `proxy_ips`, `dokploy_ips`).
#[derive(Debug, Default)]
pub struct NetState {
    /// The local reverse proxy (Traefik) addresses: only they may set `X-Real-Ip`.
    pub proxy_ips: RwLock<HashSet<String>>,
    /// Dokploy's swarm task addresses, tried before `HELM_DOKPLOY_BASE`.
    pub dokploy_ips: RwLock<Vec<String>>,
}

impl NetState {
    /// True when `ip` is a known reverse proxy address.
    pub fn is_proxy(&self, ip: &str) -> bool {
        self.proxy_ips.read().map(|s| s.contains(ip)).unwrap_or(false)
    }

    /// Replaces the proxy addresses.
    pub fn set_proxy_ips(&self, ips: impl IntoIterator<Item = String>) {
        if let Ok(mut s) = self.proxy_ips.write() {
            *s = ips.into_iter().collect();
        }
    }

    /// The Dokploy addresses.
    pub fn dokploy_ips(&self) -> Vec<String> {
        self.dokploy_ips.read().map(|v| v.clone()).unwrap_or_default()
    }

    /// Replaces the Dokploy addresses.
    pub fn set_dokploy_ips(&self, ips: Vec<String>) {
        if let Ok(mut v) = self.dokploy_ips.write() {
            *v = ips;
        }
    }
}

/// An async hook a higher crate registers so core (or a lower crate) can call it without a dependency cycle.
pub type Hook = Arc<dyn Fn(AppState) -> BoxFuture<'static, ()> + Send + Sync>;

/// Hooks registered by the agent binary at start (and by test harnesses that need them).
#[derive(Default)]
pub struct Hooks {
    /// Python `firewall_refresh()`, owned by `helm-shield`: called (in the background) when a signed request comes
    /// from a public address the device never used.
    pub firewall_refresh: OnceLock<Hook>,
    /// The web app behind a proxy that strips `/helm` (owned by the agent's `pwa` module): asked by the front layer
    /// before routing, it answers the page loads and static files of the web app and leaves everything else alone.
    pub web_shell: OnceLock<WebShell>,
}

/// See [`Hooks::web_shell`]: `Some(response)` to answer the request, `None` to route it as usual.
pub type WebShell = fn(&http::request::Parts) -> Option<axum::response::Response>;

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hooks")
            .field("firewall_refresh", &self.firewall_refresh.get().is_some())
            .field("web_shell", &self.web_shell.get().is_some())
            .finish()
    }
}

#[derive(Default)]
struct Modules {
    map: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

/// Shared state of the agent.
#[derive(Clone)]
pub struct AppState {
    /// Settings and host paths.
    pub config: Arc<Config>,
    /// Time source (manual in tests).
    pub clock: Arc<dyn Clock>,
    /// SQLite.
    pub db: Arc<Db>,
    /// Event bus.
    pub events: Arc<Events>,
    /// Read cache.
    pub cache: Arc<Cache>,
    /// Token buckets.
    pub rate: Arc<RateLimiter>,
    /// External commands (fake in tests).
    pub runner: Arc<dyn Runner>,
    /// Outbound HTTP (no redirects, no proxy from the environment).
    pub http: reqwest::Client,
    /// Country lookups.
    pub geo: Arc<GeoDb>,
    /// Signed-request nonces.
    pub nonces: Arc<Nonces>,
    /// Discovered proxy and Dokploy addresses.
    pub net: Arc<NetState>,
    /// Hooks into higher crates.
    pub hooks: Arc<Hooks>,
    /// Concurrent request slots.
    pub slots: Arc<Semaphore>,
    /// Cancelled on SIGTERM: long jobs and streams stop.
    pub shutdown: CancellationToken,
    modules: Arc<Modules>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").field("root", &self.config.root).finish_non_exhaustive()
    }
}

/// The outbound HTTP client: redirects are never followed and proxies from the environment are ignored
/// (Python used urllib, which followed redirects; a redirect from Dokploy is returned as is instead).
///
/// Certificates are checked against the host's CA store. A host without one (no `ca-certificates` package) used to
/// stop the agent from starting at all; it now falls back to the bundled Mozilla roots, still fully verified.
pub fn http_client() -> Result<reqwest::Client, ApiError> {
    match http_builder().build() {
        Ok(client) => Ok(client),
        Err(e) => {
            tracing::warn!("no usable system CA store ({e}): https uses the bundled Mozilla roots");
            bundled_roots_client()
        }
    }
}

fn http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(concat!("helm-agent/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(10))
}

/// The client with the bundled Mozilla roots only (webpki-root-certs).
pub fn bundled_roots_client() -> Result<reqwest::Client, ApiError> {
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().filter_map(|c| reqwest::Certificate::from_der(c).ok());
    http_builder().tls_certs_only(roots).build().map_err(|e| ApiError::internal(format!("http client: {e}")))
}

impl AppState {
    /// Builds the state for `config` with the real clock and runner; opens (and migrates) the database.
    pub fn new(config: Config) -> Result<Self, ApiError> {
        Self::with_parts(config, Arc::new(SystemClock), Arc::new(SystemRunner))
    }

    /// Builds the state with an explicit clock and runner (tests use `ManualClock` and `FakeRunner`).
    pub fn with_parts(config: Config, clock: Arc<dyn Clock>, runner: Arc<dyn Runner>) -> Result<Self, ApiError> {
        let db = Db::open(&config.paths.state)?;
        let http = http_client()?;
        let hostname = nix::unistd::gethostname().ok().and_then(|h| h.into_string().ok()).unwrap_or_default();
        let outbox = OutboxConfig { url: config.outbox_url.clone(), kinds: config.outbox_kinds.clone(), hostname };
        let events = Events::new(clock.clone(), config.paths.state.clone(), outbox, http.clone());
        events.load_history();
        let geo = Arc::new(GeoDb::default());
        geo.reload(&config.paths.state);
        Ok(Self {
            cache: Arc::new(Cache::new(clock.clone())),
            rate: Arc::new(RateLimiter::new(clock.clone())),
            config: Arc::new(config),
            clock,
            db,
            events,
            runner,
            http,
            geo,
            nonces: Arc::new(Nonces::default()),
            net: Arc::new(NetState::default()),
            hooks: Arc::new(Hooks::default()),
            slots: Arc::new(Semaphore::new(MAX_SLOTS)),
            shutdown: CancellationToken::new(),
            modules: Arc::new(Modules::default()),
        })
    }

    /// `time.time()`.
    pub fn now(&self) -> f64 {
        self.clock.now()
    }

    /// `int(time.time())`.
    pub fn unix(&self) -> i64 {
        self.clock.unix()
    }

    /// The per-crate state of type `T`, created with `T::default()` on first use.
    pub fn module<T: Any + Send + Sync + Default>(&self) -> Arc<T> {
        let Ok(mut map) = self.modules.map.lock() else { return Arc::new(T::default()) };
        let entry = map.entry(TypeId::of::<T>()).or_insert_with(|| Arc::new(T::default()) as Arc<dyn Any + Send + Sync>);
        match Arc::clone(entry).downcast::<T>() {
            Ok(t) => t,
            Err(_) => Arc::new(T::default()),
        }
    }

    /// Python `audit(device, action, detail, ip)`: one row, `detail` cut to 300 characters.
    pub async fn audit(&self, device: &str, action: &str, detail: impl std::fmt::Display, ip: &str) -> Result<(), ApiError> {
        let row = (self.unix(), device.to_owned(), action.to_owned(), crate::py::truncate_chars(&detail.to_string(), 300), ip.to_owned());
        self.db
            .call(move |con| {
                con.execute("INSERT INTO audit VALUES(?,?,?,?,?)", rusqlite::params![row.0, row.1, row.2, row.3, row.4])?;
                Ok(())
            })
            .await
    }

    /// Python `publish(topic, data, owners_only)`.
    pub fn publish(&self, topic: &str, data: Map<String, Value>, owners_only: bool) -> Arc<Event> {
        self.events.publish(topic, data, owners_only)
    }

    /// Python `notice_once(key, every, topic, data)`: publishes unless the same key was published less than `every`
    /// seconds ago. Returns true when it published.
    pub async fn notice_once(&self, key: &str, every: i64, topic: &str, data: Map<String, Value>) -> Result<bool, ApiError> {
        let now = self.unix();
        let key = key.to_owned();
        let fire = self
            .db
            .call(move |con| {
                let at: Option<i64> = con
                    .query_row("SELECT at FROM notices WHERE key=?", [&key], |r| r.get(0))
                    .map(Some)
                    .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?;
                if at.is_some_and(|at| now - at < every) {
                    return Ok(false);
                }
                con.execute("INSERT OR REPLACE INTO notices VALUES(?,?)", rusqlite::params![key, now])?;
                Ok(true)
            })
            .await?;
        if fire {
            self.publish(topic, data, false);
        }
        Ok(fire)
    }

    /// Python `alert_once(service, kind)`: true the first time `alert:<service>:<kind>` is raised; later calls only
    /// refresh its time and return false (until [`clear_alerts`] forgets it).
    pub async fn alert_once(&self, service: &str, kind: &str) -> Result<bool, ApiError> {
        let key = format!("alert:{service}:{kind}");
        let now = self.unix();
        self.db
            .call(move |con| {
                if con.execute("UPDATE notices SET at=? WHERE key=?", rusqlite::params![now, key])? > 0 {
                    return Ok(false);
                }
                Ok(con.execute("INSERT OR IGNORE INTO notices VALUES(?,?)", rusqlite::params![key, now])? == 1)
            })
            .await
    }

    /// Python `cached(key, ttl, fn)` (see [`Cache::cached`]).
    pub async fn cached<T, F, Fut>(&self, key: &str, ttl_secs: f64, make: F) -> Result<T, ApiError>
    where
        T: Clone + Send + Sync + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, ApiError>> + Send + 'static,
    {
        self.cache.cached(key, ttl_secs, make).await
    }

    /// Runs the registered `firewall_refresh` hook in the background (no-op when none is registered).
    pub fn spawn_firewall_refresh(&self) {
        if let Some(hook) = self.hooks.firewall_refresh.get() {
            let fut = hook(self.clone());
            tokio::spawn(fut);
        }
    }
}

/// Python `clear_alerts(con, service, quiet_since)`: forgets every `alert:<service>:*` key when none was raised after
/// `quiet_since`. True when something was forgotten. Runs inside a caller's transaction.
pub fn clear_alerts(con: &rusqlite::Connection, service: &str, quiet_since: i64) -> rusqlite::Result<bool> {
    let prefix = format!("alert:{service}:");
    let recent: Option<i64> = con
        .query_row("SELECT 1 FROM notices WHERE substr(key, 1, length(?1)) = ?1 AND at > ?2", rusqlite::params![prefix, quiet_since], |r| {
            r.get(0)
        })
        .map(Some)
        .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?;
    if recent.is_some() {
        return Ok(false);
    }
    Ok(con.execute("DELETE FROM notices WHERE substr(key, 1, length(?1)) = ?1", [prefix])? > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn state() -> (AppState, Arc<ManualClock>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(1_000_000.0));
        let s = AppState::with_parts(Config::for_root(dir.path()), clock.clone(), Arc::new(SystemRunner)).unwrap();
        (s, clock, dir)
    }

    #[test]
    fn nonces_are_single_use_until_they_expire() {
        let n = Nonces::default();
        assert!(n.use_once("a", 100.0));
        assert!(!n.use_once("a", 150.0));
        assert!(n.use_once("a", 221.0), "expired after 120 s");
        n.purge(1000.0);
        assert!(n.is_empty());
    }

    #[tokio::test]
    async fn notice_once_and_alert_once() {
        let (s, clock, _d) = state();
        assert!(s.notice_once("disk_high", 86400, "system", Map::new()).await.unwrap());
        assert!(!s.notice_once("disk_high", 86400, "system", Map::new()).await.unwrap());
        clock.advance(86400.0);
        assert!(s.notice_once("disk_high", 86400, "system", Map::new()).await.unwrap());
        assert_eq!(s.events.history().len(), 2);

        assert!(s.alert_once("web", "down").await.unwrap());
        assert!(!s.alert_once("web", "down").await.unwrap());
        let quiet = s.unix() - 1;
        assert!(!s.db.with(|con| clear_alerts(con, "web", quiet)).unwrap(), "raised after quiet_since");
        clock.advance(10.0);
        let quiet = s.unix() - 1;
        assert!(s.db.with(|con| clear_alerts(con, "web", quiet)).unwrap());
        assert!(s.alert_once("web", "down").await.unwrap(), "raised again after clearing");
    }

    #[tokio::test]
    async fn audit_cuts_detail() {
        let (s, _, _d) = state();
        s.audit("owner", "x", "é".repeat(400), "1.2.3.4").await.unwrap();
        let detail: String = s.db.with(|con| con.query_row("SELECT detail FROM audit", [], |r| r.get(0))).unwrap();
        assert_eq!(detail.chars().count(), 300);
    }

    #[derive(Default)]
    struct Counter(std::sync::atomic::AtomicUsize);

    #[tokio::test]
    async fn module_state_is_per_app_state() {
        let (a, _, _d) = state();
        let (b, _, _d2) = state();
        a.module::<Counter>().0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(a.module::<Counter>().0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(b.module::<Counter>().0.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
