//! A fake Dokploy / Coolify HTTP server (Python tests `FakeDokploy`, `FakeCoolify`) and the app builder.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use helm_core::testing::TestApp;
use http::{HeaderMap, Method, StatusCode, Uri};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// One request the fake received.
#[derive(Debug, Clone)]
pub struct Req {
    pub method: String,
    /// The path after the API prefix (`application.one`, `applications/abc/restart`).
    pub name: String,
    /// `parse_qs` first values.
    pub query: BTreeMap<String, String>,
    pub raw_query: String,
    pub body: Vec<u8>,
    pub headers: HeaderMap,
}

pub type Handler = Arc<dyn Fn(&Req) -> (u16, Vec<u8>) + Send + Sync>;

#[derive(Default)]
struct Inner {
    prefix: String,
    routes: Mutex<HashMap<String, Handler>>,
    calls: Mutex<Vec<Req>>,
    token: Mutex<Option<String>>,
}

/// A fake platform on 127.0.0.1:<random>.
#[derive(Clone)]
pub struct Fake {
    pub base: String,
    inner: Arc<Inner>,
}

async fn serve(State(inner): State<Arc<Inner>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let path = uri.path();
    let name = path.strip_prefix(inner.prefix.as_str()).unwrap_or(path).to_owned();
    let raw_query = uri.query().unwrap_or("").to_owned();
    let query = helm_core::py::parse_qs(&raw_query).into_iter().map(|(k, v)| (k, v[0].clone())).collect();
    let req = Req { method: method.to_string(), name: name.clone(), query, raw_query, body: body.to_vec(), headers };
    inner.calls.lock().unwrap().push(req.clone());
    if let Some(token) = inner.token.lock().unwrap().clone()
        && req.headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(&format!("Bearer {token}"))
    {
        return (StatusCode::UNAUTHORIZED, br#"{"message":"Unauthenticated."}"#.to_vec()).into_response();
    }
    let handler = inner.routes.lock().unwrap().get(&name).cloned();
    let (status, data) = match handler {
        Some(h) => h(&req),
        None => (404, serde_json::to_vec(&json!({"message": format!("No procedure found on path \"{name}\"")})).unwrap()),
    };
    let mut r = (StatusCode::from_u16(status).unwrap(), data).into_response();
    r.headers_mut().insert("content-type", "application/json".parse().unwrap());
    r
}

impl Fake {
    /// Starts a fake whose routes live under `prefix` (`/api/` for Dokploy, `/api/v1/` for Coolify).
    pub async fn start(prefix: &str) -> Self {
        let inner = Arc::new(Inner { prefix: prefix.to_owned(), ..Default::default() });
        let app = axum::Router::new().fallback(serve).with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base: format!("http://{addr}{prefix}"), inner }
    }

    pub async fn dokploy() -> Self {
        Self::start("/api/").await
    }

    pub async fn coolify() -> Self {
        Self::start("/api/v1/").await
    }

    /// Requests without `Authorization: Bearer <token>` get 401 (FakeCoolify).
    pub fn require_token(&self, token: &str) {
        *self.inner.token.lock().unwrap() = Some(token.to_owned());
    }

    /// A fixed JSON answer.
    pub fn route(&self, name: &str, status: u16, body: Value) {
        let data = serde_json::to_vec(&body).unwrap();
        self.route_fn(name, move |_| (status, data.clone()));
    }

    /// A fixed raw answer.
    pub fn route_raw(&self, name: &str, status: u16, body: &[u8]) {
        let data = body.to_vec();
        self.route_fn(name, move |_| (status, data.clone()));
    }

    /// A computed answer.
    pub fn route_fn(&self, name: &str, f: impl Fn(&Req) -> (u16, Vec<u8>) + Send + Sync + 'static) {
        self.inner.routes.lock().unwrap().insert(name.to_owned(), Arc::new(f));
    }

    /// A computed JSON answer.
    pub fn route_json(&self, name: &str, f: impl Fn(&Req) -> (u16, Value) + Send + Sync + 'static) {
        self.route_fn(name, move |r| {
            let (s, v) = f(r);
            (s, serde_json::to_vec(&v).unwrap())
        });
    }

    pub fn clear_routes(&self) {
        self.inner.routes.lock().unwrap().clear();
    }

    pub fn calls(&self) -> Vec<Req> {
        self.inner.calls.lock().unwrap().clone()
    }

    /// The queries of the calls to `name`.
    pub fn called(&self, name: &str) -> Vec<BTreeMap<String, String>> {
        self.calls().into_iter().filter(|r| r.name == name).map(|r| r.query).collect()
    }

    pub fn clear_calls(&self) {
        self.inner.calls.lock().unwrap().clear();
    }
}

/// The proxy routes on a test agent talking to these fakes (`HELM_DOKPLOY_KEY=test`, `HELM_COOLIFY_TOKEN=good-token`).
pub fn app(dokploy: Option<&Fake>, coolify: Option<&Fake>) -> TestApp {
    let (d, c) = (dokploy.map(|f| f.base.clone()), coolify.map(|f| f.base.clone()));
    TestApp::with_config(helm_proxy::router(), move |cfg| {
        if let Some(base) = d {
            cfg.dokploy_base = base;
            cfg.dokploy_key = Some("test".into());
        }
        if let Some(base) = c {
            cfg.coolify_base = base;
            cfg.coolify_token = Some("good-token".into());
        }
    })
}

/// Python `project(apps, compose, postgres, **more)` of test_platform.py.
pub fn project(apps: Value, compose: Value, postgres: Value, more: Value) -> Value {
    let mut env = json!({"environmentId": "env1", "name": "production", "applications": apps, "compose": compose,
        "postgres": postgres, "redis": [], "mysql": [], "mariadb": [], "mongo": []});
    if let (Some(env), Value::Object(more)) = (env.as_object_mut(), more) {
        for (k, v) in more {
            env.insert(k, v);
        }
    }
    json!({"projectId": "p1", "name": "shop", "description": "", "environments": [env]})
}

/// Events of `kind` published so far.
pub fn events(t: &TestApp, kind: &str) -> Vec<Value> {
    t.state
        .events
        .history()
        .into_iter()
        .filter(|e| e.get("kind").and_then(Value::as_str) == Some(kind))
        .map(|e| Value::Object((*e).clone()))
        .collect()
}
