//! Shared helpers of the helm-watch tests: a scripted network probe, an app with it, events, notices, and a tiny DER
//! writer for the certificates of `acme.json`.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

use base64::Engine;
use futures::future::BoxFuture;
use helm_core::testing::TestApp;
use helm_watch::{Family, Probe};
use p256::pkcs8::EncodePublicKey;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const SERVER_IP: &str = "203.0.113.10";
pub const DAY: i64 = 86400;

/// A scripted network: DNS table, site answers and certificate dates, with call logs.
#[derive(Default)]
pub struct FakeProbe {
    /// host -> (A, AAAA)
    pub dns: Mutex<HashMap<String, (Vec<String>, Vec<String>)>>,
    /// host -> (state, reason); unknown hosts: `a*` up `HTTP 200 · 12`, others down `HTTP 502 · 3`.
    pub sites: Mutex<HashMap<String, (String, String)>>,
    pub expiry: Mutex<HashMap<String, i64>>,
    pub status: Mutex<HashMap<String, u16>>,
    pub checked: Mutex<Vec<String>>,
    pub cert_calls: Mutex<Vec<String>>,
    pub resolved: Mutex<Vec<(String, Family)>>,
}

impl FakeProbe {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn dns(&self, table: &[(&str, &[&str], &[&str])]) {
        let mut d = self.dns.lock().unwrap();
        d.clear();
        for (host, a, aaaa) in table {
            d.insert((*host).to_owned(), (a.iter().map(|s| (*s).to_owned()).collect(), aaaa.iter().map(|s| (*s).to_owned()).collect()));
        }
    }

    pub fn expiry(&self, host: &str, at: i64) {
        self.expiry.lock().unwrap().insert(host.to_owned(), at);
    }

    pub fn checked(&self) -> Vec<String> {
        self.checked.lock().unwrap().clone()
    }

    pub fn cert_calls(&self) -> Vec<String> {
        self.cert_calls.lock().unwrap().clone()
    }
}

impl Probe for FakeProbe {
    fn http_check<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (String, String)> {
        self.checked.lock().unwrap().push(host.to_owned());
        let answer = self.sites.lock().unwrap().get(host).cloned().unwrap_or_else(|| {
            if host.starts_with('a') { ("up".into(), "HTTP 200 \u{b7} 12".into()) } else { ("down".into(), "HTTP 502 \u{b7} 3".into()) }
        });
        Box::pin(async move { answer })
    }

    fn http_status<'a>(&'a self, host: &'a str) -> BoxFuture<'a, u16> {
        let s = self.status.lock().unwrap().get(host).copied().unwrap_or(0);
        Box::pin(async move { s })
    }

    fn cert_expiry<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Option<i64>> {
        self.cert_calls.lock().unwrap().push(host.to_owned());
        let at = self.expiry.lock().unwrap().get(host).copied();
        Box::pin(async move { at })
    }

    fn resolve<'a>(&'a self, host: &'a str, family: Family) -> BoxFuture<'a, Vec<String>> {
        self.resolved.lock().unwrap().push((host.to_owned(), family));
        let key = host.trim_end_matches('.').to_lowercase();
        let malformed = host.is_empty() || helm_watch::pyfmt::idna_error(host).is_some();
        let rec = if malformed { None } else { self.dns.lock().unwrap().get(&key).cloned() };
        let mut out = match (rec, family) {
            (Some((a, _)), Family::V4) => a,
            (Some((_, aaaa)), Family::V6) => aaaa,
            (None, _) => Vec::new(),
        };
        out.sort();
        out.dedup();
        Box::pin(async move { out })
    }
}

/// An app serving the watch routes with a fake probe.
pub fn app() -> (TestApp, Arc<FakeProbe>) {
    let t = TestApp::new(helm_watch::router());
    let probe = FakeProbe::new();
    helm_watch::set_probe(&t.state, probe.clone());
    (t, probe)
}

/// Kinds of the published events, oldest first.
pub fn kinds(t: &TestApp) -> Vec<String> {
    t.state.events.history().iter().map(|e| e.get("kind").and_then(Value::as_str).unwrap_or("").to_owned()).collect()
}

/// The published events, oldest first.
pub fn published(t: &TestApp) -> Vec<Map<String, Value>> {
    t.state.events.history().iter().map(|e| (**e).clone()).collect()
}

/// An event in the history, as Python's tests appended them.
pub fn history_event(t: &TestApp, kind: &str, at: i64, service: Option<&str>, message: &str, title: &str) {
    let mut m = Map::new();
    m.insert("id".into(), Value::String(format!("system-{at}-{kind}")));
    m.insert("at".into(), at.into());
    m.insert("kind".into(), kind.into());
    m.insert("title".into(), (if title.is_empty() { kind } else { title }).into());
    m.insert("titleFr".into(), format!("fr {kind}").into());
    m.insert("message".into(), message.into());
    if let Some(s) = service {
        m.insert("service".into(), s.into());
    }
    t.state.publish("system", m, false);
}

pub fn notices(t: &TestApp) -> HashMap<String, i64> {
    t.state
        .db
        .with(|con| {
            let mut stmt = con.prepare("SELECT key, at FROM notices")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect()
        })
        .unwrap()
}

pub fn age_notices(t: &TestApp, seconds: i64) {
    t.state.db.with(|con| con.execute("UPDATE notices SET at = at - ?", [seconds])).unwrap();
}

pub fn exec(t: &TestApp, sql: &str) {
    let sql = sql.to_owned();
    t.state.db.with(move |con| con.execute_batch(&sql)).unwrap();
}

// ------------------------------------------------------------------ certificates for acme.json

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn name(org: Option<&str>, cn: Option<&str>) -> Vec<u8> {
    let mut rdns = Vec::new();
    for (oid, value) in [(&[0x55u8, 0x04, 0x0a][..], org), (&[0x55, 0x04, 0x03][..], cn)] {
        if let Some(v) = value {
            rdns.push(der(0x31, &seq(&[der(0x06, oid), der(0x0c, v.as_bytes())])));
        }
    }
    seq(&rdns)
}

fn time(at: i64) -> Vec<u8> {
    let d = chrono::DateTime::from_timestamp(at, 0).unwrap();
    if d.format("%Y").to_string().parse::<i32>().unwrap() < 2050 {
        der(0x17, d.format("%y%m%d%H%M%SZ").to_string().as_bytes())
    } else {
        der(0x18, d.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}

/// A PEM certificate (signature not checked by `certs()`): issuer `O`/`CN`, subject CN, validity.
pub fn cert_pem(issuer_org: Option<&str>, issuer_cn: Option<&str>, subject: &str, not_before: i64, not_after: i64) -> String {
    let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let spki = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
    let alg = seq(&[der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let tbs = seq(&[
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[1]),
        alg.clone(),
        name(issuer_org, issuer_cn),
        seq(&[time(not_before), time(not_after)]),
        name(None, Some(subject)),
        spki,
    ]);
    let sig = der(0x03, &[&[0u8][..], &seq(&[der(0x02, &[1]), der(0x02, &[1])])].concat());
    let cert = seq(&[tbs, alg, sig]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

pub fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}
