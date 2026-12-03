//! Helpers shared by the apps integration tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use futures::future::BoxFuture;
use helm_apps::dto::Container;
use helm_core::config::Config;
use helm_core::runner::{Cmd, LineStream, Output, RunError, Runner, SystemRunner};
use helm_core::testing::{FakeRunner, TestApp, TestDevice, signed_headers};
use helm_core::{AppState, clock::ManualClock};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

/// A swarm task id: 25 lowercase letters and digits.
pub const TASK: &str = "q1w2e3r4t5y6u7i8o9p0a1s2d";

pub fn app() -> TestApp {
    TestApp::new(helm_apps::router())
}

/// A row of `GET /containers` with only the fields the samplers read.
pub fn row(name: &str, cpu: f64, mem: i64) -> Container {
    Container {
        name: name.into(),
        service: name.into(),
        image: String::new(),
        state: String::new(),
        health: None,
        cpu_percent: cpu,
        mem_bytes: mem,
        mem_limit_bytes: 0,
        net_rx_bytes: 0,
        net_tx_bytes: 0,
        restarts: 0,
        started_at: None,
        app_name: None,
        history: Vec::new(),
    }
}

/// Inserts `container_samples` rows.
pub fn samples(state: &AppState, rows: &[(i64, &str, f64, i64)]) {
    let rows: Vec<(i64, String, f64, i64)> = rows.iter().map(|(a, n, c, m)| (*a, (*n).to_owned(), *c, *m)).collect();
    state
        .db
        .with(move |con| {
            for (at, name, cpu, mem) in &rows {
                con.execute("INSERT INTO container_samples VALUES(?,?,?,?)", rusqlite::params![at, name, cpu, mem])?;
            }
            Ok(())
        })
        .unwrap();
}

/// What the fake docker prints for `docker logs <name>`: (stdout, stderr). A name not in the map is a missing
/// container (exit 1 with docker's message), like the Python suite's fake docker.
pub type Logs = Arc<Mutex<HashMap<String, (String, String)>>>;

/// Scripts `docker ps --format {{.Names}}` and `docker logs ... <name>`.
pub fn fake_docker(runner: &FakeRunner, names: &[&str], logs: &Logs) {
    runner.on(&["docker", "ps", "--format", "{{.Names}}"], &(names.join("\n") + "\n"));
    let logs = logs.clone();
    runner.on_fn(&["docker", "logs"], move |cmd: &Cmd| {
        let name = cmd.argv.last().cloned().unwrap_or_default();
        Ok(match logs.lock().unwrap().get(&name) {
            Some((out, err)) => Output { code: Some(0), stdout: out.clone(), stderr: err.clone() },
            None => {
                Output { code: Some(1), stdout: String::new(), stderr: format!("Error response from daemon: No such container: {name}\n") }
            }
        })
    });
}

pub fn logs_of(pairs: &[(&str, &str, &str)]) -> Logs {
    Arc::new(Mutex::new(pairs.iter().map(|(n, o, e)| ((*n).to_owned(), ((*o).to_owned(), (*e).to_owned()))).collect()))
}

/// Events of the history with this `kind`.
pub fn events(state: &AppState, kind: &str) -> Vec<serde_json::Map<String, Value>> {
    state.events.history().iter().filter(|e| e.get("kind").and_then(Value::as_str) == Some(kind)).map(|e| e.as_ref().clone()).collect()
}

pub fn revoke(state: &AppState, id: &str) {
    let id = id.to_owned();
    state.db.with(move |con| con.execute("UPDATE devices SET revoked=1 WHERE id=?", [id])).unwrap();
}

/// A response whose body is read event by event.
pub struct SseReader {
    pub status: StatusCode,
    pub headers: HeaderMap,
    body: Option<Body>,
    buf: String,
}

impl SseReader {
    /// The next `(event, data)`, or None when the stream ended (or nothing came for 10 s).
    pub async fn event(&mut self) -> Option<(String, Value)> {
        loop {
            if let Some(end) = self.buf.find("\n\n") {
                let frame: String = self.buf.drain(..end + 2).collect();
                let mut name = String::new();
                let mut data = Value::Null;
                for line in frame.lines() {
                    if let Some(n) = line.strip_prefix("event: ") {
                        name = n.to_owned();
                    } else if let Some(d) = line.strip_prefix("data: ") {
                        data = serde_json::from_str(d).unwrap();
                    }
                }
                return Some((name, data));
            }
            let body = self.body.as_mut()?;
            match tokio::time::timeout(Duration::from_secs(10), body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Ok(bytes) = frame.into_data() {
                        self.buf.push_str(std::str::from_utf8(&bytes).unwrap());
                    }
                }
                _ => {
                    self.body = None;
                    return None;
                }
            }
        }
    }

    /// Every remaining event.
    pub async fn rest(&mut self) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        while let Some(e) = self.event().await {
            out.push(e);
        }
        out
    }

    /// The client leaves.
    pub fn close(&mut self) {
        self.body = None;
    }
}

/// Sends a request without reading the body.
pub async fn open(router: &axum::Router, req: Request<Body>) -> SseReader {
    let resp = router.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    SseReader { status: parts.status, headers: parts.headers, body: Some(body), buf: String::new() }
}

/// A signed GET opened as a stream.
pub async fn stream(t: &TestApp, device: &TestDevice, target: &str) -> SseReader {
    open(&t.router, t.request(Method::GET, target).signed(device).build()).await
}

/// A runner that runs real programs, with `docker` replaced by a script.
pub struct ScriptRunner {
    pub docker: PathBuf,
}

impl ScriptRunner {
    fn fix(&self, mut argv: Vec<String>) -> Vec<String> {
        if argv.first().map(String::as_str) == Some("docker") {
            argv[0] = self.docker.to_string_lossy().into_owned();
        }
        argv
    }
}

impl Runner for ScriptRunner {
    fn run(&self, mut cmd: Cmd) -> BoxFuture<'_, Result<Output, RunError>> {
        cmd.argv = self.fix(cmd.argv);
        SystemRunner.run(cmd)
    }

    fn stream(&self, argv: Vec<String>, merge_stderr: bool) -> Result<LineStream, RunError> {
        SystemRunner.stream(self.fix(argv), merge_stderr)
    }

    fn which(&self, program: &str) -> Option<PathBuf> {
        SystemRunner.which(program)
    }
}

/// An app on real processes (`docker` is the script `docker_sh`), for the tests that watch a child die.
pub struct ProcApp {
    pub state: AppState,
    pub router: axum::Router,
    pub root: tempfile::TempDir,
    pub owner: TestDevice,
    pub member: TestDevice,
}

impl ProcApp {
    pub fn new(docker_sh: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let docker = root.path().join("bin/docker");
        std::fs::create_dir_all(docker.parent().unwrap()).unwrap();
        std::fs::write(&docker, format!("#!/bin/sh\nD='{}'\n{docker_sh}\n", root.path().display())).unwrap();
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = Config::for_root(root.path());
        let state = AppState::with_parts(config, Arc::new(ManualClock::at_system_time()), Arc::new(ScriptRunner { docker })).unwrap();
        let owner = TestDevice::new("owner", "owner");
        let member = TestDevice::new("member", "member");
        for (d, role) in [(&owner, "owner"), (&member, "member")] {
            let (id, name, key) = (d.id.clone(), d.name.clone(), d.pubkey_b64());
            state
                .db
                .with(move |con| {
                    con.execute("INSERT INTO devices VALUES(?,?,?,?,0,0,'127.0.0.1',0)", rusqlite::params![id, name, role, key])
                })
                .unwrap();
        }
        let (router, _) = helm_core::app::build(state.clone(), helm_core::openapi::root().merge(helm_apps::router()));
        Self { state, router, root, owner, member }
    }

    pub async fn stream(&self, device: &TestDevice, target: &str) -> SseReader {
        let mut b = Request::builder().method(Method::GET).uri(target);
        for (k, v) in signed_headers(device, "GET", target, b"", self.state.unix()) {
            b = b.header(k, v);
        }
        let mut req = b.body(Body::empty()).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))));
        open(&self.router, req).await
    }

    pub fn pid(&self) -> Option<i32> {
        std::fs::read_to_string(self.root.path().join("logs.pid")).ok()?.trim().parse().ok()
    }
}

/// True while the process runs (not a zombie).
pub fn running(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.split_once(") ").map(|(_, rest)| !rest.starts_with(['Z', 'X'])))
        .unwrap_or(false)
}

pub async fn wait_for(mut check: impl FnMut() -> bool, secs: u64) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    check()
}
