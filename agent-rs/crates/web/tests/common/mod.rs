//! Shared helpers of the web tests: Traefik access-log lines shaped like the Python suite's `hit()`, zone files, a
//! fake shield (the Python suite patches the same functions) and a few database shortcuts.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use futures::future::BoxFuture;
use helm_core::accesslog::utc_stamp;
use helm_core::prelude::*;
use helm_core::testing::TestApp;
use helm_shield::dto;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const CF_EDGE: &str = "173.245.48.10";
pub const FR_IP: &str = "81.2.69.16";
pub const DE_IP: &str = "85.214.1.1";
pub const BR_IP: &str = "177.10.0.1";
pub const CN_IP: &str = "36.1.1.1";
pub const SN_IP: &str = "41.82.3.4";
pub const ZONES: &[(&str, &str)] =
    &[("fr", "81.2.0.0/16"), ("de", "85.214.0.0/16"), ("br", "177.0.0.0/8"), ("cn", "36.0.0.0/8"), ("sn", "41.82.0.0/16")];
pub const UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";

/// Python `iso(ago, now)`.
pub fn iso(now: f64, ago: f64) -> String {
    utc_stamp(now - ago)
}

/// One Traefik JSON access-log entry (Python `hit()`), built field by field.
#[derive(Debug, Clone)]
pub struct Hit {
    pub ip: String,
    pub path: String,
    pub status: Value,
    pub host: String,
    pub ago: f64,
    pub ms: f64,
    pub size: i64,
    pub cf_ip: Option<String>,
    pub cf_country: Option<String>,
    pub extra: Vec<(String, Option<Value>)>,
}

pub fn hit() -> Hit {
    Hit {
        ip: FR_IP.into(),
        path: "/".into(),
        status: json!(200),
        host: "shop.example.com".into(),
        ago: 0.0,
        ms: 12.5,
        size: 512,
        cf_ip: None,
        cf_country: None,
        extra: Vec::new(),
    }
}

impl Hit {
    pub fn ip(mut self, ip: &str) -> Self {
        self.ip = ip.into();
        self
    }
    pub fn path(mut self, path: &str) -> Self {
        self.path = path.into();
        self
    }
    pub fn status(mut self, status: i64) -> Self {
        self.status = json!(status);
        self
    }
    pub fn host(mut self, host: &str) -> Self {
        self.host = host.into();
        self
    }
    pub fn ago(mut self, ago: f64) -> Self {
        self.ago = ago;
        self
    }
    pub fn ms(mut self, ms: f64) -> Self {
        self.ms = ms;
        self
    }
    pub fn size(mut self, size: i64) -> Self {
        self.size = size;
        self
    }
    pub fn cf(mut self, ip: &str, country: &str) -> Self {
        self.cf_ip = Some(ip.into());
        self.cf_country = Some(country.into());
        self
    }
    pub fn cf_ip(mut self, ip: &str) -> Self {
        self.cf_ip = Some(ip.into());
        self
    }
    /// Sets a field (`None` removes it).
    pub fn set(mut self, key: &str, value: Option<Value>) -> Self {
        self.extra.push((key.into(), value));
        self
    }

    pub fn entry(&self, now: f64) -> Map<String, Value> {
        let stamp = iso(now, self.ago);
        let dur = (self.ms * 1e6) as i64;
        let mut e = Map::new();
        fn put(e: &mut Map<String, Value>, k: &str, v: Value) {
            e.insert(k.to_owned(), v);
        }
        put(&mut e, "ClientAddr", json!(format!("{}:51234", self.ip)));
        put(&mut e, "ClientHost", json!(self.ip));
        put(&mut e, "ClientPort", json!("51234"));
        put(&mut e, "ClientUsername", json!("-"));
        put(&mut e, "DownstreamContentSize", json!(self.size));
        put(&mut e, "DownstreamStatus", self.status.clone());
        put(&mut e, "Duration", json!(dur));
        put(&mut e, "OriginContentSize", json!(self.size));
        put(&mut e, "OriginDuration", json!(dur - 90000));
        put(&mut e, "OriginStatus", self.status.clone());
        put(&mut e, "Overhead", json!(90000));
        put(&mut e, "RequestAddr", json!(self.host));
        put(&mut e, "RequestContentSize", json!(0));
        put(&mut e, "RequestCount", json!(1));
        put(&mut e, "RequestHost", json!(self.host));
        put(&mut e, "RequestMethod", json!("GET"));
        put(&mut e, "RequestPath", json!(self.path));
        put(&mut e, "RequestPort", json!("-"));
        put(&mut e, "RequestProtocol", json!("HTTP/2.0"));
        put(&mut e, "RequestScheme", json!("https"));
        put(&mut e, "RetryAttempts", json!(0));
        put(&mut e, "RouterName", json!("shop-router@docker"));
        put(&mut e, "ServiceName", json!("shop-service@docker"));
        put(&mut e, "StartLocal", json!(format!("{stamp}.123456789Z")));
        put(&mut e, "StartUTC", json!(format!("{stamp}.123456789Z")));
        put(&mut e, "entryPointName", json!("websecure"));
        put(&mut e, "level", json!("info"));
        put(&mut e, "msg", json!(""));
        put(&mut e, "request_User-Agent", json!(UA));
        put(&mut e, "time", json!(format!("{stamp}Z")));
        if let Some(ip) = &self.cf_ip {
            put(&mut e, "request_Cf-Connecting-Ip", json!(ip));
        }
        if let Some(cc) = &self.cf_country {
            put(&mut e, "request_Cf-Ipcountry", json!(cc));
        }
        for (k, v) in &self.extra {
            match v {
                Some(v) => put(&mut e, k, v.clone()),
                None => {
                    e.remove(k);
                }
            }
        }
        e
    }

    pub fn line(&self, now: f64) -> String {
        serde_json::to_string(&Value::Object(self.entry(now))).unwrap()
    }

    /// `(StartUTC second, raw line)`, the way `access_lines` and the traffic pass hand them over.
    pub fn pair(&self, now: f64) -> (String, Vec<u8>) {
        pair_of(self.line(now).into_bytes())
    }
}

pub fn pair_of(raw: Vec<u8>) -> (String, Vec<u8>) {
    let ts = helm_web::traffic::start_utc(&raw).expect("a StartUTC");
    (ts, raw)
}

/// One line of the log: an entry or raw text.
pub enum Line {
    Hit(Box<Hit>),
    Raw(String),
}

impl From<Hit> for Line {
    fn from(h: Hit) -> Self {
        Line::Hit(Box::new(h))
    }
}

impl From<&str> for Line {
    fn from(s: &str) -> Self {
        Line::Raw(s.into())
    }
}

impl From<String> for Line {
    fn from(s: String) -> Self {
        Line::Raw(s)
    }
}

pub fn log_path(t: &TestApp) -> PathBuf {
    t.state.config.paths.access_logs[0].clone()
}

/// Python `write_log(entries)`: one line each, newline terminated.
pub fn write_log(t: &TestApp, lines: Vec<Line>) -> PathBuf {
    write_log_to(t, &log_path(t), lines, false)
}

pub fn write_log_to(t: &TestApp, path: &PathBuf, lines: Vec<Line>, append: bool) -> PathBuf {
    let now = t.state.now();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut f = std::fs::OpenOptions::new().create(true).write(true).append(append).truncate(!append).open(path).unwrap();
    let mut text = String::new();
    for l in lines {
        match l {
            Line::Hit(h) => text.push_str(&h.line(now)),
            Line::Raw(r) => text.push_str(&r),
        }
        text.push('\n');
    }
    f.write_all(text.as_bytes()).unwrap();
    path.clone()
}

/// `n` copies of a hit.
pub fn times(h: Hit, n: usize) -> Vec<Line> {
    (0..n).map(|_| Line::Hit(Box::new(h.clone()))).collect()
}

/// Python `zones(**ranges)`.
pub fn zones(t: &TestApp, codes: &[&str]) {
    let state_dir = t.state.config.paths.state.clone();
    for (cc, net) in ZONES.iter().filter(|(cc, _)| codes.contains(cc)) {
        let path = helm_core::geo::zone_path(&state_dir, cc, if net.contains(':') { 6 } else { 4 });
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
        writeln!(f, "{net}").unwrap();
    }
    t.state.geo.reload(&state_dir);
}

/// Python `device(...)`.
pub fn device(t: &TestApp, id: &str, role: &str, last_ip: Option<&str>, revoked: i64) {
    let (id, role, last_ip) = (id.to_owned(), role.to_owned(), last_ip.map(str::to_owned));
    t.state
        .db
        .with(move |con| {
            con.execute(
                "INSERT INTO devices VALUES(?,?,?,?,0,0,?,?)",
                rusqlite::params![id.clone(), id.clone(), role, format!("pub-{id}"), last_ip, revoked],
            )
        })
        .unwrap();
}

pub fn jail_local(t: &TestApp, text: &str) {
    t.write(&t.state.config.paths.jail_local.clone(), text);
}

pub fn exec(t: &TestApp, sql: &str) {
    let sql = sql.to_owned();
    t.state.db.with(move |con| con.execute_batch(&sql)).unwrap();
}

/// Rows of a table as JSON arrays, sorted.
pub fn rows(t: &TestApp, table: &str) -> Vec<Value> {
    let sql = format!("SELECT * FROM {table}");
    let mut out: Vec<Value> = t
        .state
        .db
        .with(move |con| helm_core::db::query_json(con, &sql, []))
        .unwrap()
        .into_iter()
        .map(|m| Value::Array(m.into_iter().map(|(_, v)| v).collect()))
        .collect();
    out.sort_by_key(|v| v.to_string());
    out
}

/// Events published so far, oldest first.
pub fn events(t: &TestApp) -> Vec<Map<String, Value>> {
    t.state.events.history().iter().map(|e| e.as_ref().clone()).collect()
}

// ---------------------------------------------------------------- fake shield

/// A shield the tests script, like the Python suite's `mock.patch.object(agent, ...)`.
pub struct FakeShield {
    pub geo: Mutex<Result<dto::GeoApplied, String>>,
    pub lowtrust: Mutex<Result<dto::PerimeterState, String>>,
    pub originlock: Mutex<Result<dto::PerimeterState, String>>,
    pub panic: Mutex<Result<dto::PanicState, String>>,
    pub bans: Mutex<Result<Vec<dto::Ban>, String>>,
    pub jails: Mutex<Result<Vec<dto::F2bJail>, String>>,
    pub crowdsec: Mutex<Result<dto::CrowdsecState, String>>,
    pub banned: Mutex<Result<BTreeSet<String>, String>>,
    pub agent_port: Mutex<Result<dto::AgentPort, String>>,
    pub ssh: Mutex<Option<i64>>,
    pub cscli: Mutex<bool>,
    pub decisions: Mutex<Result<Vec<Value>, String>>,
    pub alerts: Mutex<Result<Vec<Value>, String>>,
    pub alert_calls: Mutex<Vec<(String, u32)>>,
    pub ban_limits: Mutex<Vec<usize>>,
    pub emitted: Mutex<Vec<(String, Map<String, Value>)>>,
    pub banned_calls: Mutex<usize>,
}

impl Default for FakeShield {
    fn default() -> Self {
        Self {
            geo: Mutex::new(Ok(dto::GeoApplied { active: false, ranges: 0, requested: 0, ipv6: false, open_ports: vec![] })),
            lowtrust: Mutex::new(Ok(dto::PerimeterState { wanted: false, active: false })),
            originlock: Mutex::new(Ok(dto::PerimeterState { wanted: true, active: false })),
            panic: Mutex::new(Ok(dto::PanicState { active: false, enforced: false, until: None })),
            bans: Mutex::new(Ok(vec![])),
            jails: Mutex::new(Ok(vec![])),
            crowdsec: Mutex::new(Ok(dto::CrowdsecState { installed: false, ..Default::default() })),
            banned: Mutex::new(Ok(BTreeSet::new())),
            agent_port: Mutex::new(Ok(dto::AgentPort { allowed: vec![], active: false, error: None })),
            ssh: Mutex::new(None),
            cscli: Mutex::new(false),
            decisions: Mutex::new(Ok(vec![])),
            alerts: Mutex::new(Ok(vec![])),
            alert_calls: Mutex::new(vec![]),
            ban_limits: Mutex::new(vec![]),
            emitted: Mutex::new(vec![]),
            banned_calls: Mutex::new(0),
        }
    }
}

fn reply<T: Clone + Send + 'static>(m: &Mutex<Result<T, String>>) -> BoxFuture<'static, ApiResult<T>> {
    let r = m.lock().unwrap().clone().map_err(ApiError::bad);
    Box::pin(async move { r })
}

impl helm_web::ShieldReads for FakeShield {
    fn geo_applied<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::GeoApplied>> {
        reply(&self.geo)
    }
    fn perimeter_state<'a>(&'a self, _s: &'a AppState, name: &'a str) -> BoxFuture<'a, ApiResult<dto::PerimeterState>> {
        if name == "lowtrust" { reply(&self.lowtrust) } else { reply(&self.originlock) }
    }
    fn panic_state<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::PanicState>> {
        reply(&self.panic)
    }
    fn f2b_bans<'a>(&'a self, _s: &'a AppState, limit: usize) -> BoxFuture<'a, ApiResult<Vec<dto::Ban>>> {
        self.ban_limits.lock().unwrap().push(limit);
        let r = self.bans.lock().unwrap().clone().map(|mut b| {
            b.truncate(limit);
            b
        });
        Box::pin(async move { r.map_err(ApiError::bad) })
    }
    fn f2b_jails<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<Vec<dto::F2bJail>>> {
        reply(&self.jails)
    }
    fn crowdsec_state<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::CrowdsecState>> {
        reply(&self.crowdsec)
    }
    fn firewall_banned<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<BTreeSet<String>>> {
        *self.banned_calls.lock().unwrap() += 1;
        reply(&self.banned)
    }
    fn agent_port_state<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::AgentPort>> {
        reply(&self.agent_port)
    }
    fn ssh_lock_entries<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<Option<i64>>> {
        let n = *self.ssh.lock().unwrap();
        Box::pin(async move { Ok(n) })
    }
    fn crowdsec_decisions<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, ApiResult<Vec<Value>>> {
        reply(&self.decisions)
    }
    fn crowdsec_alerts<'a>(&'a self, _s: &'a AppState, since: &'a str, limit: u32) -> BoxFuture<'a, ApiResult<Vec<Value>>> {
        self.alert_calls.lock().unwrap().push((since.to_owned(), limit));
        reply(&self.alerts)
    }
    fn crowdsec_installed(&self, _s: &AppState) -> bool {
        *self.cscli.lock().unwrap()
    }
    fn emit(&self, _s: &AppState, batch: Vec<helm_shield::alerts::Alert>) {
        self.emitted.lock().unwrap().extend(batch);
    }
}

/// A web app with a fake shield installed.
pub fn app() -> (TestApp, Arc<FakeShield>) {
    app_with(|_| {})
}

pub fn app_with(tweak: impl FnOnce(&mut helm_core::config::Config)) -> (TestApp, Arc<FakeShield>) {
    let t = TestApp::with_config(helm_web::router(), tweak);
    let fake = Arc::new(FakeShield::default());
    helm_web::set_shield(&t.state, fake.clone());
    (t, fake)
}

/// A fail2ban ban like shield's `f2b_bans` returns.
pub fn ban(ip: &str, jail: &str, at: i64, reason: &str) -> dto::Ban {
    dto::Ban {
        ip: ip.into(),
        jail: Some(jail.into()),
        source: jail.into(),
        reason: reason.into(),
        reason_fr: reason.into(),
        banned_at: at,
        until: None,
        evidence: None,
        stalwart_id: None,
        country: None,
    }
}

/// Primes watch's `dns` cache (Python patches `dns_check`).
pub async fn prime_dns(t: &TestApp, rows: &[(&str, &str)]) {
    let rows: Vec<helm_watch::dto::DnsRow> = rows
        .iter()
        .map(|(host, status)| helm_watch::dto::DnsRow {
            host: (*host).into(),
            a: vec![],
            aaaa: vec![],
            status: (*status).into(),
            server_ip: "5.9.1.2".into(),
        })
        .collect();
    let _: Vec<helm_watch::dto::DnsRow> = t.state.cached("dns", 300.0, move || async move { Ok(rows) }).await.unwrap();
}

/// Primes watch's `routed` cache.
pub async fn prime_routed(t: &TestApp, hosts: &[&str]) {
    let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
    let _: Vec<String> = t.state.cached("routed", 120.0, move || async move { Ok(hosts) }).await.unwrap();
}
