//! Test helpers (feature `testing`, enable it in `[dev-dependencies]`): a temporary `HELM_ROOT`, an app built from
//! a module router with the real front layer, the owner and member devices of the Python test base, signed
//! requests, a manual clock and a scripted command runner.
//!
//! ```ignore
//! let t = TestApp::new(helm_shield::router());
//! t.runner.on(&["nft", "-j", "list"], "{\"nftables\": []}");
//! let r = t.get(&t.owner, "/shield").await;
//! assert_eq!(r.status, 200);
//! assert_eq!(r.json()["bans"], json!([]));
//! ```
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use crate::app;
use crate::auth::{B64, signing_message};
use crate::clock::ManualClock;
use crate::config::Config;
use crate::runner::{Cmd, LineStream, Output, RunError, Runner};
use crate::state::AppState;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use base64::Engine;
use bytes::Bytes;
use futures::future::BoxFuture;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use utoipa_axum::router::OpenApiRouter;

// ------------------------------------------------------------------ devices and signatures

/// A phone with a P-256 key (deterministic from its id).
#[derive(Clone)]
pub struct TestDevice {
    pub id: String,
    pub name: String,
    pub key: SigningKey,
}

impl std::fmt::Debug for TestDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestDevice").field("id", &self.id).finish()
    }
}

impl TestDevice {
    pub fn new(id: &str, name: &str) -> Self {
        let mut seed = Sha256::digest(format!("helm-test-device:{id}").as_bytes()).to_vec();
        let key = loop {
            if let Ok(k) = SigningKey::from_slice(&seed) {
                break k;
            }
            seed = Sha256::digest(&seed).to_vec();
        };
        Self { id: id.into(), name: name.into(), key }
    }

    /// Base64 DER SubjectPublicKeyInfo (what the phone sends when pairing and what `devices.pubkey` holds).
    pub fn pubkey_b64(&self) -> String {
        let der = self.key.verifying_key().to_public_key_der().unwrap();
        B64.encode(der.as_bytes())
    }

    /// Base64 DER signature over `message`.
    pub fn sign(&self, message: &[u8]) -> String {
        let sig: Signature = self.key.sign(message);
        B64.encode(sig.to_der().as_bytes())
    }

    /// The raw `r||s` form (refused by the agent).
    pub fn sign_raw(&self, message: &[u8]) -> String {
        let sig: Signature = self.key.sign(message);
        B64.encode(sig.to_bytes())
    }
}

static NONCE: AtomicU64 = AtomicU64::new(1);

/// A fresh 32-hex nonce.
pub fn nonce() -> String {
    let n = NONCE.fetch_add(1, Ordering::SeqCst);
    hex::encode(&Sha256::digest(format!("nonce-{n}-{:?}", std::thread::current().id()).as_bytes())[..16])
}

/// The four signature headers for a request.
pub fn signed_headers(device: &TestDevice, method: &str, target: &str, body: &[u8], stamp: i64) -> Vec<(&'static str, String)> {
    let nonce = nonce();
    let stamp = stamp.to_string();
    let sig = device.sign(&signing_message(method, target, &stamp, &nonce, body));
    vec![("X-Helm-Device", device.id.clone()), ("X-Helm-Time", stamp), ("X-Helm-Nonce", nonce), ("X-Helm-Signature", sig)]
}

// ------------------------------------------------------------------ fake runner

type FakeFn = Arc<dyn Fn(&Cmd) -> Result<Output, RunError> + Send + Sync>;

#[derive(Clone)]
enum FakeReply {
    Output(Output),
    Err(fn(&str) -> RunError),
    Fn(FakeFn),
}

/// One recorded command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub argv: Vec<String>,
    pub stdin: Option<Vec<u8>>,
}

/// A scripted [`Runner`]: replies are matched by argv prefix, the most recent matching rule wins, an unmatched
/// command behaves like a missing program. Every call is recorded.
#[derive(Default)]
pub struct FakeRunner {
    rules: Mutex<Vec<(Vec<String>, FakeReply)>>,
    streams: Mutex<Vec<(Vec<String>, Vec<String>)>>,
    programs: Mutex<HashSet<String>>,
    calls: Mutex<Vec<Call>>,
}

impl std::fmt::Debug for FakeRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeRunner").finish_non_exhaustive()
    }
}

fn owned(prefix: &[&str]) -> Vec<String> {
    prefix.iter().map(|s| (*s).to_owned()).collect()
}

impl FakeRunner {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn rule(&self, prefix: &[&str], reply: FakeReply) {
        self.rules.lock().unwrap().push((owned(prefix), reply));
    }

    /// Exit 0 with `stdout`.
    pub fn on(&self, prefix: &[&str], stdout: &str) {
        self.on_output(prefix, Output { code: Some(0), stdout: stdout.into(), stderr: String::new() });
    }

    pub fn on_output(&self, prefix: &[&str], out: Output) {
        self.rule(prefix, FakeReply::Output(out));
    }

    /// Exit `code` with `stderr`.
    pub fn on_fail(&self, prefix: &[&str], code: i32, stderr: &str) {
        self.on_output(prefix, Output { code: Some(code), stdout: String::new(), stderr: stderr.into() });
    }

    /// The program is missing.
    pub fn on_missing(&self, prefix: &[&str]) {
        self.rule(prefix, FakeReply::Err(|p| RunError::NotFound(p.to_owned())));
    }

    /// The command times out.
    pub fn on_timeout(&self, prefix: &[&str]) {
        self.rule(prefix, FakeReply::Err(|p| RunError::Timeout(p.to_owned(), 0)));
    }

    /// A computed reply (sees argv and stdin).
    pub fn on_fn(&self, prefix: &[&str], f: impl Fn(&Cmd) -> Result<Output, RunError> + Send + Sync + 'static) {
        self.rule(prefix, FakeReply::Fn(Arc::new(f)));
    }

    /// Lines a streaming command (`docker logs -f`, `docker events`) prints before it exits.
    pub fn on_stream(&self, prefix: &[&str], lines: &[&str]) {
        self.streams.lock().unwrap().push((owned(prefix), owned(lines)));
    }

    /// `which(program)` finds it.
    pub fn install(&self, program: &str) {
        self.programs.lock().unwrap().insert(program.to_owned());
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// Calls whose argv starts with `prefix`.
    pub fn calls_to(&self, prefix: &[&str]) -> Vec<Call> {
        let p = owned(prefix);
        self.calls().into_iter().filter(|c| c.argv.starts_with(&p)).collect()
    }

    pub fn called(&self, prefix: &[&str]) -> bool {
        !self.calls_to(prefix).is_empty()
    }

    pub fn clear_calls(&self) {
        self.calls.lock().unwrap().clear();
    }
}

impl Runner for FakeRunner {
    fn run(&self, cmd: Cmd) -> BoxFuture<'_, Result<Output, RunError>> {
        self.calls.lock().unwrap().push(Call { argv: cmd.argv.clone(), stdin: cmd.stdin.clone() });
        let reply = self.rules.lock().unwrap().iter().rev().find(|(p, _)| cmd.argv.starts_with(p)).map(|(_, r)| r.clone());
        let program = cmd.program().to_owned();
        Box::pin(async move {
            match reply {
                None => Err(RunError::NotFound(program)),
                Some(FakeReply::Output(o)) => Ok(o),
                Some(FakeReply::Err(f)) => Err(f(&program)),
                Some(FakeReply::Fn(f)) => f(&cmd),
            }
        })
    }

    fn stream(&self, argv: Vec<String>, _merge_stderr: bool) -> Result<LineStream, RunError> {
        self.calls.lock().unwrap().push(Call { argv: argv.clone(), stdin: None });
        let found = self.streams.lock().unwrap().iter().rev().find(|(p, _)| argv.starts_with(p)).map(|(_, l)| l.clone());
        match found {
            Some(lines) => Ok(Box::pin(futures::stream::iter(lines))),
            None => Err(RunError::NotFound(argv.first().cloned().unwrap_or_default())),
        }
    }

    fn which(&self, program: &str) -> Option<PathBuf> {
        self.programs.lock().unwrap().contains(program).then(|| PathBuf::from(format!("/usr/bin/{program}")))
    }
}

// ------------------------------------------------------------------ app

/// A response read in full.
#[derive(Debug, Clone)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl TestResponse {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }

    /// The `error` message of an error reply.
    pub fn error(&self) -> String {
        self.json()["error"].as_str().unwrap_or_default().to_owned()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// A request being built.
pub struct TestRequest<'a> {
    app: &'a TestApp,
    method: Method,
    target: String,
    body: Vec<u8>,
    device: Option<TestDevice>,
    headers: Vec<(String, String)>,
    peer: SocketAddr,
}

impl TestRequest<'_> {
    pub fn signed(mut self, device: &TestDevice) -> Self {
        self.device = Some(device.clone());
        self
    }

    pub fn json(mut self, value: &Value) -> Self {
        self.body = crate::pyjson::to_vec(value).unwrap();
        self
    }

    pub fn body(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.body = bytes.into();
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// French replies.
    pub fn french(self) -> Self {
        self.header("Accept-Language", "fr-FR,fr;q=0.9")
    }

    /// The socket peer (default 127.0.0.1:40000).
    pub fn from(mut self, peer: &str) -> Self {
        self.peer = SocketAddr::new(peer.parse().unwrap(), 40000);
        self
    }

    pub fn build(self) -> Request<Body> {
        let mut b = Request::builder().method(self.method.clone()).uri(&self.target);
        if let Some(d) = &self.device {
            for (k, v) in signed_headers(d, self.method.as_str(), &self.target, &self.body, self.app.state.unix()) {
                b = b.header(k, v);
            }
        }
        if !self.body.is_empty() {
            b = b.header("Content-Length", self.body.len().to_string());
        }
        for (k, v) in &self.headers {
            b = b.header(k, v);
        }
        let mut req = b.body(Body::from(self.body)).unwrap();
        req.extensions_mut().insert(ConnectInfo(self.peer));
        req
    }

    pub async fn send(self) -> TestResponse {
        let app = self.app;
        app.send(self.build()).await
    }
}

/// An agent on a temporary `HELM_ROOT` with the owner and member phones of the Python test base.
pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    pub clock: Arc<ManualClock>,
    pub runner: Arc<FakeRunner>,
    pub root: tempfile::TempDir,
    pub owner: TestDevice,
    pub member: TestDevice,
    pub openapi: utoipa::openapi::OpenApi,
}

impl TestApp {
    /// An app serving `routes` (use `OpenApiRouter::new()` for core-only tests).
    pub fn new(routes: OpenApiRouter<AppState>) -> Self {
        Self::with_config(routes, |_| {})
    }

    /// Same, with config changes applied before the state is built (env vars of the Python tests).
    pub fn with_config(routes: OpenApiRouter<AppState>, tweak: impl FnOnce(&mut Config)) -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config::for_root(root.path());
        config.dokploy_base = "http://127.0.0.1:9/api/".into();
        config.coolify_base = "http://127.0.0.1:9/api/v1/".into();
        config.stalwart_url = "http://127.0.0.1:9/jmap/".into();
        config.ipinfo_url = "http://127.0.0.1:9/{ip}".into();
        config.no_lookups = true;
        tweak(&mut config);
        for dir in [config.paths.perimeter.clone(), config.paths.deploy_logs.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let clock = Arc::new(ManualClock::at_system_time());
        let runner = FakeRunner::new();
        let state = AppState::with_parts(config, clock.clone(), runner.clone()).unwrap();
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
        let (router, openapi) = app::build(state.clone(), crate::openapi::root().merge(routes));
        Self { state, router, clock, runner, root, owner, member, openapi }
    }

    pub fn request(&self, method: Method, target: &str) -> TestRequest<'_> {
        TestRequest {
            app: self,
            method,
            target: target.to_owned(),
            body: Vec::new(),
            device: None,
            headers: Vec::new(),
            peer: "127.0.0.1:40000".parse().unwrap(),
        }
    }

    pub async fn send(&self, req: Request<Body>) -> TestResponse {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let body = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
        TestResponse { status: parts.status, headers: parts.headers, body }
    }

    pub async fn get(&self, device: &TestDevice, target: &str) -> TestResponse {
        self.request(Method::GET, target).signed(device).send().await
    }

    pub async fn post(&self, device: &TestDevice, target: &str, body: &Value) -> TestResponse {
        self.request(Method::POST, target).signed(device).json(body).send().await
    }

    pub async fn put(&self, device: &TestDevice, target: &str, body: &Value) -> TestResponse {
        self.request(Method::PUT, target).signed(device).json(body).send().await
    }

    /// Path of a file under the temporary root (`/etc/x` -> `<root>/etc/x`).
    pub fn host(&self, path: &str) -> PathBuf {
        self.state.config.host(path)
    }

    /// Writes a file under the root, creating parent folders.
    pub fn write(&self, path: &std::path::Path, text: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, text).unwrap();
    }

    /// Audit rows, newest first: (device, action, detail, ip).
    pub fn audit_rows(&self) -> Vec<(String, String, String, String)> {
        self.state
            .db
            .with(|con| {
                let mut stmt = con.prepare("SELECT device, action, detail, ip FROM audit ORDER BY rowid DESC")?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
                rows.collect()
            })
            .unwrap()
    }
}
