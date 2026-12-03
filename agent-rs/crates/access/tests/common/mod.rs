//! Shared helpers of the access integration tests (the Python `PairCase` and `Base` set-ups).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use helm_core::events::Event;
use helm_core::events::Subscription;
use helm_core::testing::{TestApp, TestDevice, TestResponse};
use http::Method;
use serde_json::{Value, json};
use std::sync::Arc;

/// The agent with the Python test base's owner and member phones.
pub fn app() -> TestApp {
    TestApp::new(helm_access::router())
}

/// A fresh agent with nobody paired yet (Python `PairCase`).
pub fn fresh() -> TestApp {
    let t = app();
    t.state.db.with(|con| con.execute("DELETE FROM devices", [])).unwrap();
    t
}

/// A new phone key.
pub fn phone(seed: &str) -> TestDevice {
    TestDevice::new(seed, "Pixel")
}

/// The same key under the id the agent gave it.
pub fn as_id(d: &TestDevice, id: &str) -> TestDevice {
    TestDevice { id: id.to_owned(), name: d.name.clone(), key: d.key.clone() }
}

/// The current pairing code (Python `agent.current_code()`).
pub fn code(t: &TestApp) -> String {
    helm_access::pairing::current_code(&t.state).unwrap()
}

/// An unsigned request from `ip` (through the local proxy header, like the Python tests).
pub async fn public(t: &TestApp, method: Method, path: &str, body: Option<&Value>, ip: &str) -> TestResponse {
    let mut r = t.request(method, path).header("X-Real-Ip", ip);
    if let Some(b) = body {
        r = r.json(b);
    }
    r.send().await
}

/// `POST /pair/claim` with `code` (the current one when None).
pub async fn claim(t: &TestApp, code_: Option<&str>, key: &TestDevice, ip: &str, name: &str) -> TestResponse {
    let c = code_.map_or_else(|| code(t), str::to_owned);
    public(t, Method::POST, "/pair/claim", Some(&json!({"code": c, "publicKey": key.pubkey_b64(), "deviceName": name})), ip).await
}

/// Claims with a new key; returns the owner phone under its new id.
pub async fn claim_owner(t: &TestApp) -> TestDevice {
    let key = phone("first-owner");
    let r = claim(t, None, &key, "45.1.1.1", "Pixel").await;
    assert_eq!(r.status, 200, "{}", r.text());
    t.state.rate.clear();
    as_id(&key, r.json()["deviceId"].as_str().unwrap())
}

/// `POST /pair/request`.
pub async fn ask(t: &TestApp, key: &TestDevice, ip: &str, name: &str) -> TestResponse {
    public(t, Method::POST, "/pair/request", Some(&json!({"publicKey": key.pubkey_b64(), "deviceName": name})), ip).await
}

/// `GET /pair/status?requestId=`.
pub async fn status(t: &TestApp, request_id: &str) -> TestResponse {
    public(t, Method::GET, &format!("/pair/status?requestId={request_id}"), None, "45.2.2.2").await
}

/// Audit actions, oldest first.
pub fn actions(t: &TestApp) -> Vec<String> {
    let mut v: Vec<String> = t.audit_rows().into_iter().map(|r| r.1).collect();
    v.reverse();
    v
}

/// Events received so far on a subscription.
pub fn drain(sub: &mut Subscription) -> Vec<Arc<Event>> {
    let mut out = Vec::new();
    while let Ok(e) = sub.rx.try_recv() {
        out.push(e);
    }
    out
}

/// Runs SQL on the agent's database.
pub fn sql(t: &TestApp, statement: &str) {
    t.state.db.with(|con| con.execute_batch(statement)).unwrap();
}
