//! Python `HttpCheckTest`, `CertExpiryTest`, `HttpStatusTest`, `UptimePassLiveTest`: the real probe against local
//! HTTPS servers (`fixtures/tls_sites.py`, certificates from a throwaway CA) and the real uptime chain.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

mod common;

use helm_watch::{Family, Probe, ProbeOptions, RealProbe};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

struct Sites {
    _child: Mutex<Child>,
    _stdin: Mutex<ChildStdin>,
    _dir: tempfile::TempDir,
    folder: std::path::PathBuf,
    ca: String,
    ports: HashMap<String, u16>,
    not_after: HashMap<String, i64>,
    closed: u16,
    silent: u16,
}

/// A port nobody listens on (connection refused).
fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A port that accepts and never answers (the TLS handshake times out).
fn silent_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in l.incoming().flatten() {
            held.push(s);
        }
    });
    port
}

static SITES: LazyLock<Sites> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls_sites.py");
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("python3 with cryptography (Dockerfile.dev installs it)");
    let stdin = child.stdin.take().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    let ports = v["ports"].as_object().unwrap().iter().map(|(k, p)| (k.clone(), p.as_u64().unwrap() as u16)).collect();
    let not_after = v["notAfter"].as_object().unwrap().iter().map(|(k, t)| (k.clone(), t.as_i64().unwrap())).collect();
    Sites {
        folder: dir.path().to_owned(),
        _child: Mutex::new(child),
        _stdin: Mutex::new(stdin),
        _dir: dir,
        ca: v["ca"].as_str().unwrap().to_owned(),
        ports,
        not_after,
        closed: closed_port(),
        silent: silent_port(),
    }
});

/// The real probe with every test name routed to the local servers and the test CA trusted.
fn probe() -> RealProbe {
    let s = &*SITES;
    let mut overrides = HashMap::new();
    let at = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
    for h in ["shop", "missing", "broken", "garbage", "hangup", "head", "get", "alias"] {
        overrides.insert(format!("{h}.helm.test"), at(s.ports["valid"]));
    }
    overrides.insert("soon.helm.test".into(), at(s.ports["soon"]));
    overrides.insert("expired.helm.test".into(), at(s.ports["expired"]));
    overrides.insert("refused.helm.test".into(), at(s.closed));
    overrides.insert("slow.helm.test".into(), at(s.silent));
    RealProbe::new(ProbeOptions {
        check_timeout: Duration::from_secs(2),
        status_timeout: Duration::from_secs(2),
        cert_timeout: Duration::from_secs(2),
        resolve_timeout: Duration::from_secs(5),
        roots_pem: vec![s.ca.clone()],
        overrides,
    })
}

/// Requests the sites saw: (method, host, user agent).
fn seen(host: &str) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(SITES.folder.join("seen.log")).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let mut w = l.splitn(3, ' ');
            let (m, h, ua) = (w.next()?, w.next()?, w.next()?);
            (h == host).then(|| (m.to_owned(), ua.to_owned()))
        })
        .collect()
}

fn latency_reason(reason: &str, status: u16) -> bool {
    let prefix = format!("HTTP {status} \u{b7} ");
    reason.strip_prefix(&prefix).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

// ------------------------------------------------------------------ http_check

#[tokio::test]
async fn http_check_up_with_latency() {
    let (state, reason) = probe().http_check("head.helm.test").await;
    assert_eq!(state, "up");
    assert!(latency_reason(&reason, 200), "{reason}");
    assert_eq!(seen("head.helm.test"), vec![("HEAD".to_owned(), "helm-agent".to_owned())]);
}

#[tokio::test]
async fn http_check_client_errors_still_mean_up() {
    let (state, reason) = probe().http_check("missing.helm.test").await;
    assert_eq!(state, "up");
    assert!(latency_reason(&reason, 404), "{reason}");
}

#[tokio::test]
async fn http_check_server_error_is_down() {
    let (state, reason) = probe().http_check("broken.helm.test").await;
    assert_eq!(state, "down");
    assert!(latency_reason(&reason, 503), "{reason}");
}

#[tokio::test]
async fn http_check_refused() {
    assert_eq!(probe().http_check("refused.helm.test").await, ("down".into(), "[Errno 111] Connection refused".into()));
}

#[tokio::test]
async fn http_check_timeout() {
    assert_eq!(probe().http_check("slow.helm.test").await, ("down".into(), "timed out".into()));
}

#[tokio::test]
async fn http_check_expired_certificate_is_down() {
    let (state, reason) = probe().http_check("expired.helm.test").await;
    assert_eq!(state, "down");
    assert!(reason.contains("CERTIFICATE_VERIFY_FAILED"), "{reason}");
    assert!(reason.chars().count() <= 80);
}

#[tokio::test]
async fn http_check_wrong_certificate_is_down() {
    let (state, reason) = probe().http_check("alias.helm.test").await;
    assert_eq!(state, "down");
    assert!(reason.contains("CERTIFICATE_VERIFY_FAILED"), "{reason}");
}

#[tokio::test]
async fn http_check_not_http_is_down() {
    let (state, reason) = probe().http_check("garbage.helm.test").await;
    assert_eq!(state, "down");
    assert!(reason.contains("SSH-2.0"), "{reason}");
}

#[tokio::test]
async fn http_check_hangup_is_down() {
    let (state, reason) = probe().http_check("hangup.helm.test").await;
    assert_eq!(state, "down");
    assert!(!reason.is_empty());
}

#[tokio::test]
async fn http_check_malformed_hostname_is_down_not_a_crash() {
    assert_eq!(probe().http_check("www..helm.test").await.0, "down");
    assert_eq!(probe().http_check("").await.0, "down");
    assert_eq!(probe().http_check("a b").await.0, "down");
}

// ------------------------------------------------------------------ cert_expiry

#[tokio::test]
async fn cert_expiry_valid_certificate() {
    assert_eq!(probe().cert_expiry("shop.helm.test").await, Some(SITES.not_after["valid"]));
}

#[tokio::test]
async fn cert_expiry_about_to_expire() {
    let expires = probe().cert_expiry("soon.helm.test").await.unwrap();
    assert_eq!(expires, SITES.not_after["soon"]);
    assert_eq!((expires - chrono::Utc::now().timestamp()).div_euclid(86400), 5);
}

#[tokio::test]
async fn cert_expiry_failures_give_no_date() {
    for host in ["expired.helm.test", "alias.helm.test", "refused.helm.test", "slow.helm.test"] {
        assert_eq!(probe().cert_expiry(host).await, None, "{host}");
    }
}

#[tokio::test]
async fn cert_expiry_of_a_peer_that_is_not_http() {
    // Python only completed the TLS handshake; the certificate is still read when HTTP fails to parse.
    assert_eq!(probe().cert_expiry("garbage.helm.test").await, Some(SITES.not_after["valid"]));
}

#[tokio::test]
async fn cert_expiry_malformed_hostname() {
    assert_eq!(probe().cert_expiry(&format!("{}.helm.test", "a".repeat(64))).await, None);
}

// ------------------------------------------------------------------ http_status

#[tokio::test]
async fn http_status_statuses() {
    let p = probe();
    assert_eq!(p.http_status("get.helm.test").await, 200);
    assert_eq!(seen("get.helm.test"), vec![("GET".to_owned(), "helm-agent".to_owned())]);
    assert_eq!(p.http_status("missing.helm.test").await, 404);
    assert_eq!(p.http_status("broken.helm.test").await, 503);
}

#[tokio::test]
async fn http_status_unreachable_is_zero() {
    for host in ["refused.helm.test", "slow.helm.test", "expired.helm.test", "hangup.helm.test"] {
        assert_eq!(probe().http_status(host).await, 0, "{host}");
    }
}

#[tokio::test]
async fn http_status_not_http_is_zero() {
    assert_eq!(probe().http_status("garbage.helm.test").await, 0);
}

// ------------------------------------------------------------------ resolve

#[tokio::test]
async fn resolve_numeric_and_malformed() {
    let p = probe();
    assert_eq!(p.resolve("127.0.0.1", Family::V4).await, vec!["127.0.0.1".to_owned()]);
    assert_eq!(p.resolve("127.0.0.1", Family::V6).await, Vec::<String>::new());
    assert_eq!(p.resolve("www..example.com", Family::V4).await, Vec::<String>::new());
    assert_eq!(p.resolve("", Family::V4).await, Vec::<String>::new());
}

// ------------------------------------------------------------------ the live uptime pass

#[tokio::test]
async fn live_uptime_pass() {
    let (t, _) = common::app();
    helm_watch::set_probe(&t.state, Arc::new(probe()));
    t.runner.on(&["docker", "ps", "-aq"], "c1\n");
    t.runner.on(
        &["docker", "inspect"],
        &serde_json::to_string(&serde_json::json!([{
            "Id": "c1", "Name": "/db",
            "State": {"Status": "running", "ExitCode": 0, "Health": {"Status": "healthy"}},
            "Config": {"Labels": null},
            "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}}
        }]))
        .unwrap(),
    );
    t.write(
        &t.state.config.paths.traefik_dynamic.join("sites.yml"),
        "rule: Host(`shop.helm.test`) || Host(`broken.helm.test`)\nrule: Host(`soon.helm.test`, `refused.helm.test`)\n",
    );
    helm_watch::uptime::uptime_pass(t.state.clone()).await.unwrap();
    let rows: Vec<(String, String, Option<i64>, Option<i64>)> = t
        .state
        .db
        .with(|con| {
            let mut s = con.prepare("SELECT name, state, latency, cert_expires FROM services ORDER BY name")?;
            let r = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            r.collect()
        })
        .unwrap();
    let states: Vec<(&str, &str)> = rows.iter().map(|r| (r.0.as_str(), r.1.as_str())).collect();
    assert_eq!(
        states,
        vec![("broken.helm.test", "down"), ("db", "up"), ("refused.helm.test", "down"), ("shop.helm.test", "up"), ("soon.helm.test", "up")]
    );
    let shop = rows.iter().find(|r| r.0 == "shop.helm.test").unwrap();
    assert!(shop.2.is_some());
    assert_eq!(shop.3, Some(SITES.not_after["valid"]));
    assert_eq!(rows.iter().find(|r| r.0 == "refused.helm.test").unwrap().3, None);
    let opened: Vec<String> = t
        .state
        .db
        .with(|con| {
            let mut s = con.prepare("SELECT service FROM incidents WHERE end IS NULL ORDER BY service")?;
            let r = s.query_map([], |r| r.get(0))?;
            r.collect()
        })
        .unwrap();
    assert_eq!(opened, vec!["broken.helm.test", "refused.helm.test"]);
    assert_eq!(common::kinds(&t), vec!["cert_expiring"]);
    assert!(common::published(&t)[0]["title"].as_str().unwrap().contains("soon.helm.test"));
}
