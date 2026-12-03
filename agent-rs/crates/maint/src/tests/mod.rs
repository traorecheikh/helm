//! Tests of the maint crate, ported from `agent/tests/test_reboot.py`, `agent/tests/test_updates_vulns.py`
//! (`QuietTest` ... `AutofixOneTest`), `test_agent.py::VulnTest` and the maint routes of `test_routes.py`.
//!
//! The Python suite patched module functions; here the same situations are produced through the seams: a scripted
//! platform ([`FakePlatform`]), a fake systemd on the [`FakeRunner`] ([`FakeSystemd`], the port of `FAKE_SYSTEMD`),
//! scripted programs (`apt`, `apt-get`, `trivy`, `docker`...), a manual clock that `sleep` advances, and a recorder in
//! place of `autofix_one` where Python mocked it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

mod apt;
mod quiet;
mod reboot;
mod routes;
mod vulns;

use crate::dto::ServiceRef;
use crate::seams::{Platform, Seams};
use bytes::Bytes;
use futures::future::BoxFuture;
use helm_core::clients::Passthrough;
use helm_core::prelude::*;
use helm_core::runner::{Cmd, Output, RunError};
use helm_core::testing::{FakeRunner, TestApp};
use http::{Method, StatusCode};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 2026-11-25 09:46:40 UTC.
pub(crate) const NOW: f64 = 1_795_600_000.0;
/// 2026-11-26 05:10 UTC, inside the learning quiet window (04:30-06:30).
pub(crate) const QUIET: f64 = 1_795_669_800.0;

/// `calendar.timegm(datetime(y, mo, d, h, mi, s))`.
pub(crate) fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> f64 {
    use chrono::TimeZone;
    chrono::Utc.with_ymd_and_hms(y, mo, d, h, mi, s).single().unwrap().timestamp() as f64
}

/// ISO 8601 UTC with `Z`.
pub(crate) fn iso(t: f64) -> String {
    crate::util::utc(t).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub(crate) fn svc(platform: &str, kind: &str, id: &str, name: &str) -> ServiceRef {
    ServiceRef { platform: platform.into(), kind: kind.into(), id: id.into(), name: name.into() }
}

pub(crate) fn app() -> ServiceRef {
    svc("dokploy", "application", "app1", "web")
}
pub(crate) fn compose() -> ServiceRef {
    svc("dokploy", "compose", "cmp1", "stack")
}
pub(crate) fn cool() -> ServiceRef {
    svc("coolify", "application", "abc123", "front")
}
pub(crate) fn pg() -> ServiceRef {
    svc("dokploy", "postgres", "pg1", "db")
}

/// Python `box(...)`: a `docker inspect` row.
#[derive(Clone)]
pub(crate) struct BoxSpec {
    pub id: &'static str,
    pub app: Option<&'static str>,
    pub name: Option<String>,
    pub running: bool,
    pub restarting: bool,
    pub health: Option<&'static str>,
    pub created: String,
    pub image: Option<String>,
    pub mounts: Vec<&'static str>,
}

pub(crate) fn spec(id: &'static str) -> BoxSpec {
    BoxSpec {
        id,
        app: Some("web-app"),
        name: None,
        running: true,
        restarting: false,
        health: None,
        created: "2026-01-01T00:00:00.000000000Z".into(),
        image: None,
        mounts: Vec::new(),
    }
}

impl BoxSpec {
    pub fn app(mut self, app: Option<&'static str>) -> Self {
        self.app = app;
        self
    }
    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.into());
        self
    }
    pub fn running(mut self, r: bool) -> Self {
        self.running = r;
        self
    }
    pub fn restarting(mut self, r: bool) -> Self {
        self.restarting = r;
        self
    }
    pub fn health(mut self, h: &'static str) -> Self {
        self.health = Some(h);
        self
    }
    pub fn created(mut self, c: String) -> Self {
        self.created = c;
        self
    }
    pub fn image(mut self, i: &str) -> Self {
        self.image = Some(i.into());
        self
    }
    pub fn mounts(mut self, m: &[&'static str]) -> Self {
        self.mounts = m.to_vec();
        self
    }
    pub fn build(self) -> Value {
        let mut state = json!({"Running": self.running, "Restarting": self.restarting});
        if let Some(h) = self.health {
            state["Health"] = json!({"Status": h});
        }
        let app = self.app.unwrap_or("None");
        let labels = match self.app {
            Some(a) => json!({"com.docker.swarm.service.name": a}),
            None => json!({}),
        };
        let name = self.name.unwrap_or_else(|| format!("{app}.1.{}", self.id));
        json!({
            "Id": self.id, "Name": format!("/{name}"), "Created": self.created,
            "Image": format!("sha256:{}{}", self.id, "0".repeat(40)),
            "Config": {"Image": self.image.unwrap_or_else(|| format!("{app}:1")), "Labels": labels},
            "State": state,
            "Mounts": self.mounts.iter().map(|t| json!({"Type": t})).collect::<Vec<_>>(),
        })
    }
}

pub(crate) fn bx(id: &'static str) -> Value {
    spec(id).build()
}

/// Python `vuln(cve, pkg, severity, fixed, installed)`.
pub(crate) fn vuln(cve: &str, pkg: &str, severity: &str, fixed: Value) -> Value {
    json!({"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0", "FixedVersion": fixed, "Severity": severity})
}

pub(crate) fn crit(cve: &str, pkg: &str) -> Value {
    vuln(cve, pkg, "CRITICAL", json!("2.0"))
}

// ------------------------------------------------------------------ scripted platform

type Route = Arc<dyn Fn(&str, &[u8]) -> (u16, Value) + Send + Sync>;

/// Python `Platform`: routes map (api, method, path) to (code, body) or to a function of (query, body).
#[derive(Default)]
pub(crate) struct FakePlatform {
    routes: Mutex<HashMap<(String, String, String), Route>>,
    pub calls: Mutex<Vec<(String, String, String, String, Vec<u8>)>>,
    http: Mutex<Option<Arc<dyn Fn(&str) -> u16 + Send + Sync>>>,
    pub http_calls: Mutex<Vec<String>>,
    pub projects_calls: std::sync::atomic::AtomicUsize,
}

impl FakePlatform {
    pub fn route(&self, api: &str, method: &str, path: &str, code: u16, body: Value) {
        self.route_fn(api, method, path, move |_, _| (code, body.clone()));
    }

    pub fn route_fn(&self, api: &str, method: &str, path: &str, f: impl Fn(&str, &[u8]) -> (u16, Value) + Send + Sync + 'static) {
        self.routes.lock().unwrap().insert((api.into(), method.into(), path.into()), Arc::new(f));
    }

    /// A raw (non-JSON) body.
    pub fn route_raw(&self, api: &str, method: &str, path: &str, code: u16, raw: &str) {
        let raw = raw.to_owned();
        self.route_fn(api, method, path, move |_, _| (code, Value::String(format!("\u{0}RAW{raw}"))));
    }

    pub fn on_http(&self, f: impl Fn(&str) -> u16 + Send + Sync + 'static) {
        *self.http.lock().unwrap() = Some(Arc::new(f));
    }

    fn handle(&self, api: &str, method: &Method, path: &str, query: &str, body: &[u8]) -> Passthrough {
        self.calls.lock().unwrap().push((api.into(), method.as_str().into(), path.into(), query.into(), body.to_vec()));
        let route = self.routes.lock().unwrap().get(&(api.to_owned(), method.as_str().to_owned(), path.to_owned())).cloned();
        let (code, data) = match route {
            Some(f) => f(query, body),
            None => (404, json!({"error": "not found"})),
        };
        let bytes = match &data {
            Value::String(s) if s.starts_with("\u{0}RAW") => s.trim_start_matches("\u{0}RAW").as_bytes().to_vec(),
            other => helm_core::pyjson::to_vec(other).unwrap(),
        };
        Passthrough { status: StatusCode::from_u16(code).unwrap(), body: Bytes::from(bytes) }
    }

    /// Paths called, optionally for one api and method.
    pub fn paths(&self, api: Option<&str>, method: Option<&str>) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| api.is_none_or(|a| c.0 == a) && method.is_none_or(|m| c.1 == m))
            .map(|c| c.2.clone())
            .collect()
    }

    pub fn last_call(&self) -> (String, String, String, String, Vec<u8>) {
        self.calls.lock().unwrap().last().cloned().unwrap()
    }
}

impl Platform for FakePlatform {
    fn dokploy<'a>(
        &'a self,
        _s: &'a AppState,
        method: Method,
        procedure: &'a str,
        query: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Passthrough> {
        Box::pin(async move { self.handle("dokploy", &method, procedure, query, &body) })
    }

    fn coolify<'a>(&'a self, _s: &'a AppState, method: Method, path: &'a str, query: &'a str, body: Bytes) -> BoxFuture<'a, Passthrough> {
        Box::pin(async move { self.handle("coolify", &method, path, query, &body) })
    }

    fn projects<'a>(&'a self, _s: &'a AppState) -> BoxFuture<'a, Passthrough> {
        // Counted apart: Python patched `service_owners` in most tests, so `project.all` never showed in the calls.
        self.projects_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let route = self.routes.lock().unwrap().get(&("dokploy".to_owned(), "GET".to_owned(), "project.all".to_owned())).cloned();
            let (code, data) = route.map_or((404, json!({"error": "not found"})), |f| f("", b""));
            Passthrough { status: StatusCode::from_u16(code).unwrap(), body: Bytes::from(helm_core::pyjson::to_vec(&data).unwrap()) }
        })
    }

    fn http_status<'a>(&'a self, _s: &'a AppState, host: &'a str) -> BoxFuture<'a, u16> {
        Box::pin(async move {
            self.http_calls.lock().unwrap().push(host.to_owned());
            let f = self.http.lock().unwrap().clone();
            f.map_or(200, |f| f(host))
        })
    }
}

// ------------------------------------------------------------------ scripted programs and systemd

/// A fake program: argv after the program name, the extra environment.
pub(crate) type Program = Arc<dyn Fn(&[String], &HashMap<String, String>) -> Result<Output, RunError> + Send + Sync>;

pub(crate) fn ok(stdout: &str) -> Result<Output, RunError> {
    Ok(Output { code: Some(0), stdout: stdout.into(), stderr: String::new() })
}

pub(crate) fn exit(code: i32, stdout: &str, stderr: &str) -> Result<Output, RunError> {
    Ok(Output { code: Some(code), stdout: stdout.into(), stderr: stderr.into() })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Unit {
    pub state: String,
    pub collect: bool,
    pub next: String,
}

#[derive(Debug, Default)]
pub(crate) struct SystemdState {
    pub units: BTreeMap<String, Unit>,
    pub calls: Vec<Vec<String>>,
    pub rebooted: u32,
    pub reboot_fails: bool,
}

/// Python `FakeSystemd` / `FAKE_SYSTEMD`: transient units keep their name while loaded; a failed unit started
/// without `--collect` stays loaded and blocks the next `systemd-run --unit` with the same name, like PID 1.
#[derive(Default)]
pub(crate) struct FakeSystemd {
    pub st: Mutex<SystemdState>,
    programs: Arc<Mutex<HashMap<String, Program>>>,
}

impl FakeSystemd {
    pub fn units(&self) -> BTreeMap<String, Unit> {
        self.st.lock().unwrap().units.clone()
    }

    pub fn unit_state(&self, unit: &str) -> Option<String> {
        self.st.lock().unwrap().units.get(unit).map(|u| u.state.clone())
    }

    pub fn calls(&self, prefix: &[&str]) -> Vec<Vec<String>> {
        self.st
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.iter().zip(prefix).all(|(a, b)| a == b) && c.len() >= prefix.len())
            .cloned()
            .collect()
    }

    pub fn set_units(&self, units: &[(&str, &str, &str)]) {
        let mut st = self.st.lock().unwrap();
        st.units =
            units.iter().map(|(n, s, next)| ((*n).to_owned(), Unit { state: (*s).into(), collect: false, next: (*next).into() })).collect();
        st.calls.clear();
    }

    /// The transient service ran and exited non-zero (or crashed).
    pub fn fail(&self, unit: &str) {
        let mut st = self.st.lock().unwrap();
        st.units.entry(unit.to_owned()).or_default().state = "failed".into();
        st.units.remove(&unit.replace(".service", ".timer"));
    }

    /// The timer elapsed: the timer unit goes away and the service becomes active.
    pub fn fire(&self) {
        let mut st = self.st.lock().unwrap();
        st.units.remove("helm-quiet-reboot.timer");
        st.units.entry("helm-quiet-reboot.service".into()).or_default().state = "active".into();
    }

    pub fn finish(&self, unit: &str, success: bool) {
        let mut st = self.st.lock().unwrap();
        let collect = st.units.get(unit).is_some_and(|u| u.collect);
        if success || collect {
            st.units.remove(unit);
        } else if let Some(u) = st.units.get_mut(unit) {
            u.state = "failed".into();
        }
    }

    fn systemd_run(&self, a: &[String]) -> Result<Output, RunError> {
        let mut unit = a.iter().find_map(|x| x.strip_prefix("--unit=")).unwrap_or_default().to_owned();
        if !unit.ends_with(".service") {
            unit.push_str(".service");
        }
        let timer_name = format!("{}.timer", unit.trim_end_matches(".service"));
        {
            let mut st = self.st.lock().unwrap();
            if st.units.contains_key(&unit) || st.units.contains_key(&timer_name) {
                return exit(
                    1,
                    "",
                    &format!("Failed to start transient service unit: Unit {unit} was already loaded or has a fragment file.\n"),
                );
            }
            let timer = a.iter().any(|x| x.starts_with("--on-calendar") || x.starts_with("--on-active"));
            let collect = a.iter().any(|x| x == "--collect");
            st.units.insert(unit.clone(), Unit { state: if timer { "inactive" } else { "active" }.into(), collect, next: String::new() });
            if timer {
                st.units.insert(timer_name, Unit { state: "active".into(), collect, next: String::new() });
            }
        }
        if !a.iter().any(|x| x == "--wait") {
            return ok("");
        }
        let start = a
            .iter()
            .enumerate()
            .position(|(i, x)| !x.starts_with('-') && (i == 0 || !["-p", "-E", "--property", "--setenv"].contains(&a[i - 1].as_str())))
            .unwrap();
        let cmd = &a[start..];
        let env: HashMap<String, String> = a
            .iter()
            .filter_map(|x| x.strip_prefix("--setenv="))
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let program = self.programs.lock().unwrap().get(&cmd[0]).cloned();
        let result = match program {
            Some(p) => p(&cmd[1..], &env),
            None => Err(RunError::NotFound(cmd[0].clone())),
        };
        self.st.lock().unwrap().units.remove(&unit);
        result
    }

    fn systemctl(&self, a: &[String]) -> Result<Output, RunError> {
        let mut st = self.st.lock().unwrap();
        let verb = a.first().cloned().unwrap_or_default();
        let units: Vec<String> = a.iter().skip(1).filter(|x| !x.starts_with('-')).cloned().collect();
        match verb.as_str() {
            "stop" => {
                for u in &units {
                    if st.units.get(u).is_some_and(|x| x.state != "failed") {
                        st.units.remove(u);
                    }
                }
            }
            "reset-failed" => {
                for u in &units {
                    if st.units.get(u).is_some_and(|x| x.state == "failed") {
                        st.units.remove(u);
                    }
                }
            }
            "is-active" => {
                let s = units.first().and_then(|u| st.units.get(u)).map_or_else(|| "inactive".to_owned(), |u| u.state.clone());
                let code = if s == "active" { 0 } else { 3 };
                return exit(code, &format!("{s}\n"), "");
            }
            "show" => {
                let next = units.first().and_then(|u| st.units.get(u)).map(|u| u.next.clone()).unwrap_or_default();
                return ok(&format!("{next}\n"));
            }
            "reboot" => {
                st.rebooted += 1;
                if st.reboot_fails {
                    return exit(1, "", "Failed to reboot: access denied\n");
                }
            }
            _ => {}
        }
        ok("")
    }
}

// ------------------------------------------------------------------ the test context

type SleepHook = Arc<dyn Fn(f64) + Send + Sync>;

pub(crate) struct Ctx {
    pub t: TestApp,
    pub platform: Arc<FakePlatform>,
    pub systemd: Arc<FakeSystemd>,
    pub recent: Arc<AtomicI64>,
    pub monitor: Arc<Mutex<f64>>,
    pub autofix_calls: Arc<Mutex<Vec<(String, ServiceRef, Vec<String>, f64)>>>,
    pub on_sleep: Arc<Mutex<Option<SleepHook>>>,
    programs: Arc<Mutex<HashMap<String, Program>>>,
}

impl Ctx {
    pub fn new() -> Self {
        Self::with_config(|_| {})
    }

    pub fn with_config(tweak: impl FnOnce(&mut helm_core::config::Config)) -> Self {
        let t = TestApp::with_config(crate::router(), tweak);
        t.clock.set(NOW);
        std::fs::create_dir_all(&t.state.config.paths.state).unwrap();
        for p in [
            &t.state.config.paths.apt_lock,
            &t.state.config.paths.reboot_required,
            &t.state.config.paths.uptime,
            &t.state.config.paths.uu_log,
        ] {
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir).unwrap();
            }
        }
        let platform = Arc::new(FakePlatform::default());
        let programs: Arc<Mutex<HashMap<String, Program>>> = Arc::default();
        let systemd = Arc::new(FakeSystemd { st: Mutex::default(), programs: programs.clone() });
        let recent = Arc::new(AtomicI64::new(0));
        let monitor = Arc::new(Mutex::new(0.0));
        let autofix_calls: Arc<Mutex<Vec<(String, ServiceRef, Vec<String>, f64)>>> = Arc::default();
        let on_sleep: Arc<Mutex<Option<SleepHook>>> = Arc::default();
        let clock = t.clock.clone();
        let hook = on_sleep.clone();
        let r = recent.clone();
        let m = monitor.clone();
        let calls = autofix_calls.clone();
        crate::seams::set_seams(
            &t.state,
            Seams {
                platform: platform.clone(),
                sleep: Arc::new(move |_s, secs| {
                    let h = hook.lock().unwrap().clone();
                    match h {
                        Some(h) => h(secs),
                        None => clock.advance(secs),
                    }
                    Box::pin(async {})
                }),
                real_recent: Arc::new(move |_s| {
                    let v = r.load(Ordering::SeqCst);
                    Box::pin(async move { Ok(v) })
                }),
                monitor_pass: Arc::new(move |_s| *m.lock().unwrap()),
                autofix_one: Some(Arc::new(move |key, svc, critical, now| calls.lock().unwrap().push((key, svc, critical, now)))),
            },
        );
        Self { t, platform, systemd, recent, monitor, autofix_calls, on_sleep, programs }
    }

    pub fn s(&self) -> &AppState {
        &self.t.state
    }

    pub fn runner(&self) -> &Arc<FakeRunner> {
        &self.t.runner
    }

    pub fn now(&self) -> f64 {
        self.t.state.now()
    }

    pub fn set_now(&self, t: f64) {
        self.t.clock.set(t);
    }

    /// The real `autofix_one` runs from `autofix_pass` (AuditTest's autofix cases use the recorder).
    pub fn real_autofix(&self) {
        let mut seams = crate::seams::seams(self.s());
        seams.autofix_one = None;
        crate::seams::set_seams(self.s(), seams);
    }

    /// A fake program on PATH (and inside `systemd-run --wait`).
    pub fn program(&self, name: &str, f: impl Fn(&[String], &HashMap<String, String>) -> Result<Output, RunError> + Send + Sync + 'static) {
        let f: Program = Arc::new(f);
        self.programs.lock().unwrap().insert(name.to_owned(), f.clone());
        self.runner().install(name);
        self.runner().on_fn(&[name], move |cmd: &Cmd| {
            let env: HashMap<String, String> = cmd.env.iter().cloned().collect();
            f(&cmd.argv[1..], &env)
        });
    }

    /// The program is gone (not on PATH, not runnable).
    pub fn remove_program(&self, name: &str) {
        self.programs.lock().unwrap().remove(name);
        self.runner().on_missing(&[name]);
    }

    /// Python `FakeSystemd(root)`: `systemctl` and `systemd-run` on PATH and `/run/systemd/system` present.
    pub fn use_systemd(&self) {
        std::fs::create_dir_all(&self.s().config.paths.systemd_runtime).unwrap();
        for name in ["systemctl", "systemd-run"] {
            let sd = self.systemd.clone();
            self.runner().install(name);
            let n = name.to_owned();
            self.runner().on_fn(&[name], move |cmd: &Cmd| {
                let a = &cmd.argv[1..];
                let mut call = vec![n.clone()];
                call.extend(a.iter().cloned());
                sd.st.lock().unwrap().calls.push(call);
                if n == "systemd-run" { sd.systemd_run(a) } else { sd.systemctl(a) }
            });
        }
    }

    /// Python `require(*pkgs)`: `/var/run/reboot-required` and its `.pkgs`.
    pub fn require(&self, pkgs: &[&str]) {
        let p = &self.s().config.paths;
        std::fs::create_dir_all(p.reboot_required.parent().unwrap()).unwrap();
        std::fs::write(&p.reboot_required, "").unwrap();
        let pkgs = if pkgs.is_empty() { vec!["linux-image-6.1.0-28-amd64"] } else { pkgs.to_vec() };
        std::fs::write(p.reboot_required_pkgs(), format!("{}\n", pkgs.join("\n"))).unwrap();
    }

    pub fn unrequire(&self) {
        let _ = std::fs::remove_file(&self.s().config.paths.reboot_required);
    }

    pub fn rb(&self) -> Map<String, Value> {
        crate::store::rb_load(self.s())
    }

    pub async fn rb_save(&self, changes: Value) {
        let Value::Object(m) = changes else { panic!("object") };
        let mut list: Vec<(&'static str, Value)> = Vec::new();
        for (k, v) in m {
            list.push((Box::leak(k.into_boxed_str()), v));
        }
        crate::store::rb_save(self.s(), list).await.unwrap();
    }

    pub fn events(&self) -> Vec<Map<String, Value>> {
        // Python's Case patched publish(): every event, owners-only ones included, in order.
        self.s().events.outbox_log().into_iter().filter_map(|(_, e)| e.as_object().cloned()).collect()
    }

    pub fn kinds(&self) -> Vec<String> {
        self.events().iter().map(|e| e.get("kind").and_then(Value::as_str).unwrap_or_default().to_owned()).collect()
    }

    pub fn event(&self, kind: &str) -> Map<String, Value> {
        let found: Vec<_> = self.events().into_iter().filter(|e| e.get("kind").and_then(Value::as_str) == Some(kind)).collect();
        found.last().cloned().unwrap_or_else(|| panic!("no {kind} event in {:?}", self.kinds()))
    }

    pub fn outbox(&self) -> Vec<Value> {
        std::fs::read_to_string(self.s().config.paths.state_file("outbox.jsonl"))
            .map(|t| t.lines().map(|l| serde_json::from_str(l).unwrap()).collect())
            .unwrap_or_default()
    }

    /// Audit rows of one action, oldest first: (device, action, detail, ip).
    pub fn audit_rows(&self, action: &str) -> Vec<(String, String, String, String)> {
        let mut rows: Vec<_> = self.t.audit_rows().into_iter().filter(|r| r.1 == action).collect();
        rows.reverse();
        rows
    }

    pub fn save_json(&self, name: &str, v: &Value) {
        helm_core::jsonfile::save_json(&self.s().config.paths.state, name, v).unwrap();
    }

    pub fn load_json(&self, name: &str) -> Map<String, Value> {
        crate::util::load_object(&self.s().config.paths.state, name)
    }

    pub fn write(&self, path: &std::path::Path, text: &str) {
        self.t.write(path, text);
    }

    /// `docker ps -q` / `docker inspect` answer the given containers (read at call time).
    /// `f` is asked once per `docker ps` (one poll); the following `docker inspect` answers the same list.
    pub fn containers(&self, f: impl Fn() -> Vec<Value> + Send + Sync + 'static) {
        let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
        let keep = seen.clone();
        self.runner().on_fn(&["docker", "ps"], move |_| {
            let list = f();
            let ids: Vec<String> = list.iter().map(|c| c["Id"].as_str().unwrap_or("x").to_owned()).collect();
            *keep.lock().unwrap() = list;
            ok(&format!("{}\n", ids.join("\n")))
        });
        self.runner().on_fn(&["docker", "inspect"], move |_| ok(&serde_json::to_string(&*seen.lock().unwrap()).unwrap()));
    }

    /// A fixed list of running containers.
    pub fn boxes(&self, list: Vec<Value>) {
        self.containers(move || list.clone());
    }

    /// Python `mock.patch.object(agent, "service_owners", return_value=(by_app, by_uuid))`: the same owners served
    /// through Dokploy's `project.all` and Coolify's `applications` / `services` / `databases`.
    pub fn owners(&self, by_app: &[(&str, ServiceRef)], by_uuid: &[(&str, ServiceRef)]) {
        let mut env = Map::new();
        for (app, svc) in by_app {
            let field = if svc.kind == "application" { "applications".to_owned() } else { svc.kind.clone() };
            let list = env.entry(field).or_insert_with(|| json!([]));
            list.as_array_mut().unwrap().push(json!({format!("{}Id", svc.kind): svc.id, "appName": app, "name": svc.name}));
        }
        self.platform.route("dokploy", "GET", "project.all", 200, json!([{"name": "p", "environments": [Value::Object(env)]}]));
        for (field, kind) in [("applications", "application"), ("services", "service"), ("databases", "database")] {
            let rows: Vec<Value> =
                by_uuid.iter().filter(|(_, s)| s.kind == kind).map(|(uuid, s)| json!({"uuid": uuid, "name": s.name})).collect();
            self.platform.route("coolify", "GET", field, 200, Value::Array(rows));
        }
    }

    /// Python `traffic(back, real, total, slots)`: rows of `traffic_slots` `back` days before today.
    pub fn traffic(&self, back: i64, base: i64, overrides: &[(i64, i64)], total: Option<i64>) {
        let day = crate::util::gm(self.now() - back as f64 * 86400.0, "%Y-%m-%d");
        let rows: Vec<(String, i64, i64, i64)> = (0..48)
            .map(|s| {
                let r = overrides.iter().find(|(slot, _)| *slot == s).map_or(base, |(_, v)| *v);
                (day.clone(), s, r, total.unwrap_or(r))
            })
            .collect();
        self.s()
            .db
            .with(move |con| {
                for (d, s, r, t) in &rows {
                    con.execute("INSERT OR REPLACE INTO traffic_slots VALUES(?,?,?,?)", rusqlite::params![d, s, r, t])?;
                }
                Ok(())
            })
            .unwrap();
    }

    /// Dokploy answers these deployments to `deployment.allCentralized` (Python patched `deploy_running`).
    pub fn deploying(&self, running: bool) {
        let rows = if running { json!([{"status": "running"}]) } else { json!([]) };
        self.platform.route("dokploy", "GET", "deployment.allCentralized", 200, rows);
    }

    /// Holds dpkg's frontend lock until the guard is dropped (Python: another process holding `lockf`).
    pub fn hold_apt_lock(&self) -> AptLock {
        use nix::fcntl::{FcntlArg, fcntl};
        use nix::libc;
        let path = &self.s().config.paths.apt_lock;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let file = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap();
        let lock = libc::flock {
            l_type: libc::F_WRLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        fcntl(&file, FcntlArg::F_OFD_SETLK(&lock)).unwrap();
        AptLock(file)
    }
}

/// A held dpkg lock.
pub(crate) struct AptLock(#[allow(dead_code)] std::fs::File);
