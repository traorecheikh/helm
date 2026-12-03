//! The platform clients seen through the proxy routes when Dokploy hangs up or never answers (Python test_api.py
//! `ProxyTest.test_post_is_sent_once_even_when_slow`, `test_reads_fall_back_to_the_next_address`, test_platform.py
//! `CoolifyTest.test_post_sends_the_body`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Fake, app};
use http::Method;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// A Dokploy that reads the request and then hangs up (`hang == false`) or never answers (`hang == true`); counts
/// the connections it accepted.
async fn broken(addr: &str, hang: bool) -> Arc<AtomicUsize> {
    let listener = TcpListener::bind(addr).await.unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if hang {
                    tokio::time::sleep(Duration::from_secs(120)).await;
                }
                drop(sock);
            });
        }
    });
    seen
}

const TIMEOUT: &str = "Dokploy did not answer in time. Check the result before trying again.";

#[tokio::test]
async fn a_post_that_may_have_reached_dokploy_is_never_sent_again() {
    // The swarm task address took the request and hung up: the deploy may be running, so the next address is not
    // tried and the phone is told to check.
    let seen = broken("127.0.0.71:3000", false).await;
    let f = Fake::dokploy().await;
    f.route("application.deploy", 200, json!({"ok": true}));
    let t = app(Some(&f), None);
    t.state.net.set_dokploy_ips(vec!["127.0.0.71".into()]);
    let r = t.post(&t.owner, "/dokploy/application.deploy", &json!({"applicationId": "a1"})).await;
    assert_eq!((r.status.as_u16(), r.text()), (504, format!(r#"{{"error": "{TIMEOUT}"}}"#)));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert!(f.called("application.deploy").is_empty(), "never sent twice");
    let audit = t.audit_rows();
    assert_eq!((audit[0].1.as_str(), audit[0].2.as_str()), ("dokploy.application.deploy", "applicationId=a1"), "audited before the call");
    let r = t.request(Method::POST, "/dokploy/application.deploy").signed(&t.owner).french().body("{}").send().await;
    assert_eq!(r.text(), format!(r#"{{"error": "{TIMEOUT}"}}"#), "Dokploy's and the client's bodies are never translated");
}

#[tokio::test]
async fn a_post_to_the_last_address_that_hangs_up_is_a_timeout() {
    let listener = TcpListener::bind("127.0.0.72:0").await.unwrap();
    let base = format!("http://{}/api/", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
        }
    });
    let t = helm_core::testing::TestApp::with_config(helm_proxy::router(), move |cfg| {
        cfg.dokploy_base = base;
        cfg.dokploy_key = Some("test".into());
    });
    let r = t.post(&t.owner, "/dokploy/application.redeploy", &json!({"applicationId": "a1"})).await;
    assert_eq!((r.status.as_u16(), r.error()), (504, TIMEOUT.to_owned()));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let r = t.get(&t.owner, "/dokploy/project.all").await;
    assert_eq!((r.status.as_u16(), r.error()), (503, "Dokploy is not reachable".to_owned()), "a read on the last address");
    assert!(!t.state.cache.contains("proxy:project.all:"));
}

#[tokio::test]
async fn reads_fall_back_to_the_next_address() {
    let seen = broken("127.0.0.73:3000", false).await;
    let f = Fake::dokploy().await;
    f.route("settings.getDokployVersion", 200, json!("v0.25"));
    f.route("application.stop", 200, json!({"ok": true}));
    let t = app(Some(&f), None);
    t.state.net.set_dokploy_ips(vec!["127.0.0.73".into()]);
    assert_eq!(t.get(&t.member, "/dokploy/settings.getDokployVersion").await.json(), json!("v0.25"));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    // PUT is not a POST for the client either (Python `method == "POST"`): no body, and the next address is tried.
    let r = t.request(Method::PUT, "/dokploy/application.stop").signed(&t.owner).body(r#"{"applicationId": "a1"}"#).send().await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"ok": true})));
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    let calls = f.calls();
    let put = calls.iter().find(|c| c.name == "application.stop").unwrap();
    assert_eq!((put.method.as_str(), put.body.is_empty()), ("PUT", true));
    assert_eq!(put.headers.get("x-api-key").and_then(|v| v.to_str().ok()), Some("test"));
}

#[tokio::test]
async fn a_swarm_address_that_never_answers_is_left_after_five_seconds() {
    let seen = broken("127.0.0.74:3000", true).await;
    let f = Fake::dokploy().await;
    f.route("project.one", 200, json!({"projectId": "p1"}));
    let t = app(Some(&f), None);
    t.state.net.set_dokploy_ips(vec!["127.0.0.74".into()]);
    let began = Instant::now();
    let r = t.get(&t.member, "/dokploy/project.one?projectId=p1").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"projectId": "p1"})));
    let took = began.elapsed();
    assert!(took >= Duration::from_secs(4) && took < Duration::from_secs(30), "{took:?}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(f.called("project.one")[0]["projectId"], "p1");
}

#[tokio::test]
async fn coolify_post_sends_the_body_and_get_does_not() {
    let c = Fake::coolify().await;
    c.require_token("good-token");
    c.route("applications/abc/restart", 201, json!({"uuid": "d1"}));
    let t = app(None, Some(&c));
    let r = t.request(Method::POST, "/coolify/applications/abc/restart").signed(&t.owner).body(r#"{"key":"A","value":"1"}"#).send().await;
    assert_eq!((r.status.as_u16(), r.json()), (201, json!({"uuid": "d1"})));
    let r = t.request(Method::GET, "/coolify/applications/abc/restart").signed(&t.owner).body("ignored for GET").send().await;
    assert_eq!(r.status, 201);
    let calls = c.calls();
    assert_eq!(calls[0].body, br#"{"key":"A","value":"1"}"#.to_vec());
    assert!(calls[1].body.is_empty());
    for call in &calls {
        assert_eq!(call.headers.get("authorization").and_then(|v| v.to_str().ok()), Some("Bearer good-token"));
        assert_eq!(call.headers.get("accept").and_then(|v| v.to_str().ok()), Some("application/json"));
    }
}
